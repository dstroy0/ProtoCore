// ProtoCore v2.0.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.c
 * @brief The client engine: RFC 4253 handshake, RFC 4252 auth, RFC 4254 channels, outbound.
 */

#include "protocore_config.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH_CLIENT

#include "crypto/asymmetric/bignum/bignum.h"         // bn_expmod_group14 (dh-group14 client)
#include "crypto/asymmetric/curve25519/curve25519.h" // Curve25519 (curve25519-sha256)
#include "crypto/asymmetric/ecdsa/ecdsa.h"           // ecdh-sha2-nistp256 + ecdsa host-key verify
#include "crypto/asymmetric/ed25519/ed25519.h"       // ssh-ed25519 host key + client auth
#include "crypto/hash/sha256/sha256.h"
#include "crypto/rng/rng.h"                // Rng
#include "locus_carcerum/locus_carcerum.h" // protocore_worker_set_self (own scratch partition)
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/client/client.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/network/network.h"
#include "network_drivers/presentation/ssh/ssh.h"
#include "network_drivers/presentation/ssh/transport/ssh_kexhash/ssh_kexhash.h" // SshKexHash (SHA-256/SHA-512 by method)
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"         // rsa-sha2-256/512 host-key verify
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h"
#endif
#include "network_drivers/transport/tcp/client/client.h"       // TcpClient: the dialed connection.
#include "network_drivers/transport/tcp/tcp.h"                 // The protocore_client_* calls.
#include "numeros_scribo/numeros_scribo.h"                     // The single frame engine.
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // The byte writers of the frames of this file.
#include "proximus_operor/proximus_operor.h"                   // proxim.put_u32 - one unaligned store, not four
#include "server/clock/clock.h"                                // protocore_millis, pcdelay
#include "server/core/worker/worker.h"                         // temporary_buf_alloc for the large hybrid C_INIT
#include "shared/log/log.h"

#if PROTOCORE_ENABLE_PQC_KEX
#include "crypto/pqc/mlkem/mlkem.h" // mlkem768x25519-sha256 hybrid (client: KeyGen + Decaps)
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
#include "crypto/pqc/sntrup761/sntrup761.h" // sntrup761x25519-sha512 hybrid (client: KeyGen + Decaps)
#endif

// ---------------------------------------------------------------------------
// Port-forward log (RFC 4254 sec 7)
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

// Log frames: this code sets the shape of each message. Thus the code parses nothing when it writes one.
static const mmgr_field LOG_FWD_FAIL[] = {{MMGR_FK_LIT, 0, 9, "ssh-fwd: "}, MMGR_STR, MMGR_END};
static const mmgr_field LOG_FWD_OPEN[] = {{MMGR_FK_LIT, 0, 46, "ssh-fwd: forwarded-tcpip open, local connect(:"},
                                          MMGR_U32,
                                          {MMGR_FK_LIT, 0, 6, ") cid="},
                                          MMGR_I64,
                                          MMGR_END};
static const mmgr_field LOG_FWD_UP[] = {
    {MMGR_FK_LIT, 0, 40, "ssh-fwd: tcpip-forward up (remote port :"}, MMGR_U32, {MMGR_FK_LIT, 0, 1, ")"}, MMGR_END};

// ---------------------------------------------------------------------------
// Client session state
// ---------------------------------------------------------------------------

#define SSH_CLI_SLOT 0 // the SSH packet/key pool entry that the client borrows (MAX_SSH_CONNS >= 1)
// The local service of a forwarded channel is on this device. Thus the bridge dials the loopback address, 127.0.0.1
// (RFC 1122 sec 3.2.1.3), in host order.
#define SSH_CLI_LOCAL_HOST 0x7F000001u

typedef struct
{
    protocore_ssh_client_cfg cfg;
    protocore_ssh_client_state state;

    int cid; ///< TCP connection to the remote server (protocore_client), or -1.
    uint32_t deadline_ms;

    SshKexAlg kex;         ///< negotiated key exchange.
    SshHostkeyAlg hostkey; ///< negotiated host-key / signature type.
    uint8_t cipher;        ///< negotiated SSH_CIPHER_*.
    uint8_t mac;           ///< negotiated SSH_MAC_* (used only when cipher == aes256-ctr).

    uint8_t kex_priv[32]; ///< our KEX private: X25519 scalar / P-256 d / DH exponent (wiped after K).
    uint8_t qc[256];      ///< our KEX public Q_C: 32 (curve/hybrid X25519) / 65 (ecdh) / 256 (DH e, big-endian).
    size_t qc_len;
#if PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_SSH_SNTRUP761
    // Hybrid decapsulation key. It lasts from C_INIT (KeyGen) to S_REPLY (Decaps) across round-trips. Thus it cannot be
    // in the per-dispatch scratch arena. A session negotiates only one hybrid. Thus the dk of ML-KEM and the sk of
    // sntrup761 share storage.
    //
    // Each embeds its public key (ek at [1152..], pk at PROTOCORE_SNTRUP761_SK_PK_OFFSET). Thus the C_INIT /
    // exchange-hash reconstruct it from here, and the code does not store it two times.
    union {
#if PROTOCORE_ENABLE_PQC_KEX
        uint8_t mlkem_dk[MLKEM768_DK_BYTES];
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
        uint8_t sntrup_sk[PROTOCORE_SNTRUP761_SK_BYTES];
#endif
    } hyb;
#endif

} SshClientStorage;

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_CLIENT_OFF_CTX 0u
static_assert(SSH_CLIENT_OFF_CTX + sizeof(SshClientStorage) <= PROTOCORE_SSH_CLIENT_BORROW,
              "PROTOCORE_SSH_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(
    SSH_CLIENT_OFF_CTX % _Alignof(SshClientStorage) == 0,
    "SSH_CLIENT_OFF_CTX is not a multiple of alignof(SshClientStorage) - SSH_CLIENT_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSH_CLIENT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const SshClientStorage *)(const void *)((w) + SSH_CLIENT_OFF_CTX),                           \
        default: (SshClientStorage *)(void *)((w) + SSH_CLIENT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_SSH_CLIENT_BORROW persistent bytes
} SshClientOwnCtx;
static SshClientOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_client_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_CLIENT_BORROW));
LocusCarcerum(ssh_client_span_site, MMGR_MAXIMUM_SECURITY(ssh_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_ssh_client_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_secure_persist_from(&ssh_client_span_site.ssh_client_span_cells,
                                                              PROTOCORE_SSH_CLIENT_BORROW);
    }
    return s_own.span;
}

// The client engine is one translation unit. Their definitions are below, in dependency order.
static void cli_send(const uint8_t *work);
static void cli_crypto_work(const uint8_t *work);
static void protocore_ssh_client_begin(const uint8_t *work);
static void protocore_ssh_client_poll(const uint8_t *work);
static void protocore_ssh_client_end(const uint8_t *work);
static void cli_fail(const char *why);
static embed_bool build_kexinit(void);
static embed_bool build_kex_public(void);
static embed_bool compute_k(const uint8_t *srv_pub, uint32_t srv_pub_len, uint8_t k_be[256]);
static embed_bool send_service_request(void);
static embed_bool handle_server_kexinit(const uint8_t *p, size_t len);
static embed_bool handle_kexdh_reply(const uint8_t *p, size_t len);
static void cli_wipe(void);

// ---------------------------------------------------------------------------
// RFC 4253 sec 10 - the outbound role's service request
// ---------------------------------------------------------------------------

static embed_bool send_service_request(void)
{
    uint8_t out[1 + 4 + 12];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = sizeof(out));
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_SERVICE_REQUEST);
    protocore_ssh_wr_cstr(&w, "ssh-userauth");
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return EMBED_FALSE;
    }
    SshClient.msg.payload = out;
    SshClient.msg.len = w.pos;
    cli_send(protocore_ssh_client_span());
    return SshClient.ok;
}

// ---------------------------------------------------------------------------
// RFC 4253 sec 8 - the outbound role's shared secret, exchange hash and host-key check
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// KEXDH_REPLY: compute K, exchange hash H, verify the host signature, derive keys, send NEWKEYS
// ---------------------------------------------------------------------------

// Compute the shared secret K (right-aligned into k_be[256]) for the negotiated method.
// RFC 4253 sec 8: K comes from the transport, which owns the method switch for both roles.
static embed_bool compute_k(const uint8_t *srv_pub, uint32_t srv_pub_len, uint8_t k_be[256])
{
    SshKexEphemeral e = {.alg = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex,
                         .priv = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv,
                         .hybrid_sk = NULL,
                         .work = (cli_crypto_work(protocore_ssh_client_span()), SshClient.work)};
#if PROTOCORE_ENABLE_PQC_KEX
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex == SSH_KEX_MLKEM768_X25519)
    {
        e.hybrid_sk = SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.mlkem_dk;
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex == SSH_KEX_SNTRUP761_X25519)
    {
        e.hybrid_sk = SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.sntrup_sk;
    }
#endif
    return ssh_kex_shared_secret(&e, srv_pub, srv_pub_len, k_be);
}

static embed_bool handle_kexdh_reply(const uint8_t *p, size_t len)
{
    Rd r = {p, len, 0, EMBED_TRUE};
    if (protocore_ssh_rd_u8(&r) != SSH_MSG_KEXDH_REPLY)
    {
        return EMBED_FALSE;
    }
    uint32_t ks_len;
    const uint8_t *ks = protocore_ssh_rd_string(&r, &ks_len); // K_S host-key blob
    uint32_t sp_len;
    const uint8_t *srv_pub = protocore_ssh_rd_string(&r, &sp_len); // Q_S (string) or f (mpint)
    uint32_t sig_len;
    const uint8_t *sig = protocore_ssh_rd_string(&r, &sig_len); // signature blob
    if (!r.ok)
    {
        return EMBED_FALSE;
    }

    // Pin the remote server by the SHA-256 fingerprint of its host-key blob (type-agnostic, as known_hosts is).
    uint8_t *fwork = (cli_crypto_work(protocore_ssh_client_span()), SshClient.work);
    if (fwork == NULL)
    {
        return EMBED_FALSE;
    }
    uint8_t fp[32];
    Sha256.hash(fwork, ks, ks_len, fp);
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = fp, .other = SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.host_pin,
                   .bytes = 32) != 0)
    {
        cli_fail("relay host key does not match the pin");
        return EMBED_FALSE;
    }

    uint8_t k_be[256];
    if (!compute_k(srv_pub, sp_len, k_be))
    {
        return EMBED_FALSE;
    }

    // RFC 4253 sec 8 H, the single implementation that both roles use. The exchange values are SSH strings for an ECDH
    // or hybrid KEX, and mpints for dh-group14. K is a string only for a hybrid. There it is a fixed 32/64-byte hash at
    // the tail of k_be.
    const SshSession *hs = &ssh_sess[SSH_CLI_SLOT];
    embed_bool pub_is_string = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex != SSH_KEX_DH_GROUP14;
    embed_bool k_is_string = EMBED_FALSE;
    const uint8_t *k_hash = k_be;
    size_t k_hash_len = 256;
#if PROTOCORE_ENABLE_PQC_KEX
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex == SSH_KEX_MLKEM768_X25519)
    {
        k_is_string = EMBED_TRUE;
        k_hash_len = 32;
        k_hash = k_be + (256 - k_hash_len);
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex == SSH_KEX_SNTRUP761_X25519)
    {
        k_is_string = EMBED_TRUE;
        k_hash_len = 64;
        k_hash = k_be + (256 - k_hash_len);
    }
#endif
    uint8_t H[SSH_KEXHASH_MAX_LEN];
    size_t h_len = 0;
    SshTransportV.slot = SSH_CLI_SLOT;
    SshTransportV.kexhash.pub_is_string = pub_is_string;
    SshTransportV.kexhash.cpub = hs->cpub;
    SshTransportV.kexhash.cpub_len = hs->cpub_len;
    SshTransportV.kexhash.spub = srv_pub;
    SshTransportV.kexhash.spub_len = sp_len;
    SshTransportV.kexhash.k_be = k_hash;
    SshTransportV.kexhash.k_len = k_hash_len;
    SshTransportV.kexhash.ks = ks;
    SshTransportV.kexhash.ks_len = ks_len;
    SshTransportV.kexhash.k_is_string = k_is_string;
    SshTransportV.kexhash.is512 = ssh_kex_is_sha512(SSH_CLIENT_CTX(protocore_ssh_client_span())->kex);
    SshTransport.exchange_hash(protocore_ssh_transport_span());
    if (SshTransportV.i32 != 0)
    {
        mmgr_buf_zero(k_be, sizeof(k_be));
        return EMBED_FALSE;
    }
    h_len = SshTransportV.kexhash.hash_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H, .src = SshTransportV.kexhash.hash, .bytes = h_len);

    if (!ssh_hostkey_verify(SSH_CLI_SLOT, ks, ks_len, sig, sig_len, H, h_len))
    {
        mmgr_buf_zero(k_be, sizeof(k_be));
        cli_fail("relay signature verification failed");
        return EMBED_FALSE;
    }

    // RFC 4253 sec 7.2: the first exchange's H becomes the session identifier, which the transport
    // owns for both roles.
    ssh_session_id_latch(SSH_CLI_SLOT, H, h_len);
    size_t sid_len = 0;
    const uint8_t *sid = ssh_session_id(SSH_CLI_SLOT, &sid_len);
    if (sid == NULL)
    {
        mmgr_buf_zero(k_be, sizeof(k_be));
        cli_fail("no session identifier after key exchange");
        return EMBED_FALSE;
    }

    // ssh_kex_install_keys populates c2s/s2c per the RFC 4253 §7.2 letters for the negotiated
    // cipher/MAC; the packet layer's is_client flag selects the send/receive direction. The hybrids
    // encode K as a fixed 32/64-byte string (k_is_string); the classical methods as an mpint. The
    // -sha512 method derives over SHA-512 (is512). Thus H and the session_id are 64 bytes.
    const embed_bool is512 = ssh_kex_is_sha512(SSH_CLIENT_CTX(protocore_ssh_client_span())->kex);
    const SshKdfInputs kdf_in = {.work = (cli_crypto_work(protocore_ssh_client_span()), SshClient.work),
                                 .K_be = k_be,
                                 .H = H,
                                 .session_id = sid,
                                 .h_len = h_len,
                                 .sid_len = sid_len,
                                 .k_is_string = k_is_string,
                                 .is512 = is512};
    ssh_kex_install_keys(SSH_CLI_SLOT, &kdf_in);
    mmgr_buf_zero(k_be, sizeof(k_be));
    mmgr_buf_zero(SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv, sizeof(((SshClientStorage *)0)->kex_priv));
#if PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_SSH_SNTRUP761
    mmgr_buf_zero((uint8_t *)&SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb, sizeof(((SshClientStorage *)0)->hyb));
#endif

    uint8_t nk = SSH_MSG_NEWKEYS;
    SshClient.msg.payload = &nk;
    SshClient.msg.len = 1;
    cli_send(protocore_ssh_client_span());
    if (!(SshClient.ok))
    {
        return EMBED_FALSE;
    }
    SshTransportV.slot = SSH_CLI_SLOT;
    SshTransport.newkeys_sent(protocore_ssh_transport_span()); // outbound switches to the epoch this exchange derived
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// RFC 4253 sec 7.1 and sec 8 - the outbound role's KEXINIT and ephemeral
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Algorithm negotiation + KEXINIT (client)
// ---------------------------------------------------------------------------

// RFC 4253 sec 7.1 build, the single implementation that both roles use. The code builds the payload in the own storage
// of the connection, and the transport keeps it as I_C.
static embed_bool build_kexinit(void)
{
    uint8_t *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), SSH_CLI_SLOT);
    uint8_t *base = ssh_ptr;
    if (base == NULL)
    {
        return EMBED_FALSE;
    }
    uint8_t *out = base + SSH_OFF_KEXINIT;
    size_t n = 0;
    SshTransportV.slot = SSH_CLI_SLOT;
    SshTransportV.out_args.out = out;
    SshTransportV.out_args.cap = PROTOCORE_SSH_KEXINIT_S_MAX;
    SshTransport.kexinit_build(protocore_ssh_transport_span());
    n = SshTransportV.out_args.out_len;
    if ((SshTransportV.i32) != 0)
    {
        return EMBED_FALSE;
    }
    SshClient.msg.payload = out;
    SshClient.msg.len = n;
    cli_send(protocore_ssh_client_span());
    return SshClient.ok;
}

// Generate our KEX ephemeral for the negotiated method and build Q_C / e into
// SSH_CLIENT_CTX(protocore_ssh_client_span())->qc.
static embed_bool build_kex_public(void)
{
    uint8_t *work = (cli_crypto_work(protocore_ssh_client_span()), SshClient.work);
    switch (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex)
    {
    case SSH_KEX_CURVE25519:
        RngV.fill_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        RngV.fill_args.len = 32;
        Rng.fill(protocore_rng_span());
        Curve25519V.x25519_base_args.scalar = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        Curve25519V.x25519_base_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc;
        Curve25519.x25519_base(work);
        SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = 32;
        return EMBED_TRUE;
    case SSH_KEX_ECDH_NISTP256:
        // Draw a valid P-256 scalar (pubkey derivation rejects 0 / >= group order).
        for (int tries = 0; tries < 8; tries++)
        {
            RngV.fill_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
            RngV.fill_args.len = 32;
            Rng.fill(protocore_rng_span());
            embed_bool ecdsa_ok = Ecdsa.pubkey(work, SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv,
                                               SSH_CLIENT_CTX(protocore_ssh_client_span())->qc);
            if (ecdsa_ok)
            {
                SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = PROTOCORE_ECDSA_P256_PUB_LEN; // 65
                return EMBED_TRUE;
            }
        }
        return EMBED_FALSE;
    case SSH_KEX_DH_GROUP14: {
        // e = g^x mod p, g = 2 (RFC 3526 group 14). x is a 256-bit exponent.
        RngV.fill_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        RngV.fill_args.len = 32;
        Rng.fill(protocore_rng_span());
        protocore_bignum g;
        protocore_bignum x;
        protocore_bignum e;
        uint8_t two = 2;
        BignumV.from_bytes_args.out = &g;
        BignumV.from_bytes_args.bytes = &two;
        BignumV.from_bytes_args.len = 1;
        Bignum.from_bytes(work);
        BignumV.from_bytes_args.out = &x;
        BignumV.from_bytes_args.bytes = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        BignumV.from_bytes_args.len = 32;
        Bignum.from_bytes(work);
        BignumV.expmod_args.out = &e;
        BignumV.expmod_args.base = &g;
        BignumV.expmod_args.exp = &x;
        Bignum.expmod_group14(work);
        BignumV.to_bytes_args.bytes = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc;
        BignumV.to_bytes_args.in = &e;
        Bignum.to_bytes(work);
        SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = 256;
        mmgr_buf_zero(&x, sizeof(x));
        mmgr_buf_zero(&e, sizeof(e));
        return EMBED_TRUE;
    }
#if PROTOCORE_ENABLE_PQC_KEX
    case SSH_KEX_MLKEM768_X25519: {
        // ML-KEM-768 keypair (dk kept for Decaps; dk embeds ek) + an X25519 ephemeral. The code assembles C_INIT (ek ||
        // Q_C) at send time. Q_C is in qc[0..31].
        uint8_t d[32], z[32], ek[MLKEM768_EK_BYTES];
        RngV.fill_args.out = d;
        RngV.fill_args.len = sizeof(d);
        Rng.fill(protocore_rng_span());
        RngV.fill_args.out = z;
        RngV.fill_args.len = sizeof(z);
        Rng.fill(protocore_rng_span());
        MlKem.keygen(work, d, z, ek, SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.mlkem_dk);
        mmgr_buf_zero(d, sizeof(d));
        mmgr_buf_zero(z, sizeof(z));
        mmgr_buf_zero(ek, sizeof(ek)); // ek persists inside mlkem_dk
        RngV.fill_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        RngV.fill_args.len = 32;
        Rng.fill(protocore_rng_span());
        Curve25519V.x25519_base_args.scalar = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        Curve25519V.x25519_base_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc;
        Curve25519.x25519_base(work);
        SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = 32;
        return EMBED_TRUE;
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    case SSH_KEX_SNTRUP761_X25519: {
        // sntrup761 keypair (sk kept for Decaps; sk embeds pk) + an X25519 ephemeral. The code assembles C_INIT (pk ||
        // Q_C) at send time from sk. Q_C is in qc[0..31]. The code needs pk only for a short time here, because sk
        // embeds a copy. Thus it borrows the scratch arena.
        uint8_t *pk = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_SNTRUP761_PK_BYTES,
                                                                              protocore_plain_owner());
        if (!pk)
        {
            return EMBED_FALSE;
        }
        Sntrup761.keypair(work, pk, SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.sntrup_sk);
        protocore_plain_guard()->buf_release(
            pk, protocore_plain_owner()); // pk persists inside sntrup_sk at PROTOCORE_SNTRUP761_SK_PK_OFFSET
        RngV.fill_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        RngV.fill_args.len = 32;
        Rng.fill(protocore_rng_span());
        Curve25519V.x25519_base_args.scalar = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv;
        Curve25519V.x25519_base_args.out = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc;
        Curve25519.x25519_base(work);
        SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = 32;
        return EMBED_TRUE;
    }
#endif
    default:
        // A key exchange that this build leaves out has no public value.
        break;
    }
    return EMBED_FALSE;
}

// Parse the server KEXINIT, negotiate every category, store I_S, and send KEXDH_INIT.
static embed_bool handle_server_kexinit(const uint8_t *p, size_t len)
{
    // RFC 4253 sec 7.1 parse + negotiate, the one implementation both roles consume.
    SshTransportV.slot = SSH_CLI_SLOT;
    SshTransportV.pkt.payload = p;
    SshTransportV.pkt.len = len;
    SshTransport.kexinit_parse(protocore_ssh_transport_span());
    if ((SshTransportV.i32) != 0)
    {
        return EMBED_FALSE;
    }
    const SshSession *ns = &ssh_sess[SSH_CLI_SLOT];
    SSH_CLIENT_CTX(protocore_ssh_client_span())->kex = ns->kex_alg;
    SSH_CLIENT_CTX(protocore_ssh_client_span())->hostkey = ns->hostkey_alg;
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cipher = ns->cipher_alg_s2c;
    SSH_CLIENT_CTX(protocore_ssh_client_span())->mac = ns->mac_alg_s2c;

    if (!build_kex_public())
    {
        return EMBED_FALSE;
    }

#if PROTOCORE_ENABLE_PQC_KEX
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex == SSH_KEX_MLKEM768_X25519)
    {
        // KEX_HYBRID_INIT (msg 30): string(C_INIT) where C_INIT = ek || Q_C (1216 B). Too large for
        // the stack packet buffer. Thus build it in the client's scratch arena.
        SshSession *hs = &ssh_sess[SSH_CLI_SLOT];
        const uint8_t *ek =
            SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.mlkem_dk + 1152; // ek follows the 1152-byte dk_pke in dk
        const size_t clen = MLKEM768_EK_BYTES + 32;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub, .src = ek, .bytes = MLKEM768_EK_BYTES);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub + MLKEM768_EK_BYTES,
                   .src = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc, .bytes = 32);
        hs->cpub_len = (uint16_t)clen;
        const size_t plen = 1 + 4 + clen;
        uint8_t *out = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(plen, protocore_plain_owner());
        if (!out)
        {
            return EMBED_FALSE;
        }
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = plen);
        EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXDH_INIT);
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = (uint32_t)clen, .bytes = 4);
        EMBED_CALL(byteio.raw, OctetusCfg, .write_span = &w, .src = (const uint8_t *)hs->cpub, .bytes = clen);
        embed_bool ok =
            EMBED_CALL(spat.ok, SpatiumCfg, .span = w) && (SshClient.msg.payload = out, SshClient.msg.len = w.pos,
                                                           cli_send(protocore_ssh_client_span()), SshClient.ok);
        protocore_plain_guard()->buf_release(out, protocore_plain_owner());
        return ok;
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex == SSH_KEX_SNTRUP761_X25519)
    {
        // KEX_HYBRID_INIT (msg 30): string(C_INIT), where C_INIT = sntrup761_pk || Q_C (1190 B). The code reconstructs
        // pk from sk, which embeds it. Too large for the stack packet buffer. Thus the code builds the packet in the
        // scratch arena of the client.
        SshSession *hs = &ssh_sess[SSH_CLI_SLOT];
        const uint8_t *pk =
            SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.sntrup_sk + PROTOCORE_SNTRUP761_SK_PK_OFFSET;
        const size_t clen = PROTOCORE_SNTRUP761_PK_BYTES + 32;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub, .src = pk, .bytes = PROTOCORE_SNTRUP761_PK_BYTES);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub + PROTOCORE_SNTRUP761_PK_BYTES,
                   .src = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc, .bytes = 32);
        hs->cpub_len = (uint16_t)clen;
        const size_t plen = 1 + 4 + clen;
        uint8_t *out = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(plen, protocore_plain_owner());
        if (!out)
        {
            return EMBED_FALSE;
        }
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = plen);
        EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXDH_INIT);
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = (uint32_t)clen, .bytes = 4);
        EMBED_CALL(byteio.raw, OctetusCfg, .write_span = &w, .src = (const uint8_t *)hs->cpub, .bytes = clen);
        embed_bool ok =
            EMBED_CALL(spat.ok, SpatiumCfg, .span = w) && (SshClient.msg.payload = out, SshClient.msg.len = w.pos,
                                                           cli_send(protocore_ssh_client_span()), SshClient.ok);
        protocore_plain_guard()->buf_release(out, protocore_plain_owner());
        return ok;
    }
#endif

    // KEXDH_INIT (msg 30): string(Q_C) for curve/ecdh, mpint(e) for DH. The exchange hash takes the value as it is
    // here, before each encoding.
    SshSession *hs = &ssh_sess[SSH_CLI_SLOT];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub, .src = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc,
               .bytes = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len);
    hs->cpub_len = (uint16_t)SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len;

    uint8_t out[1 + 4 + 260];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = sizeof(out));
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXDH_INIT);
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex == SSH_KEX_DH_GROUP14)
    {
        // mpint(e): minimal, with a sign byte if the top bit is 1.
        uint32_t i = 0;
        while (i < SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len &&
               SSH_CLIENT_CTX(protocore_ssh_client_span())->qc[i] == 0)
        {
            i++;
        }
        size_t mag = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len - i;
        embed_bool pad = (mag > 0 && (SSH_CLIENT_CTX(protocore_ssh_client_span())->qc[i] & 0x80) != 0);
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = (uint32_t)(mag + (pad ? 1 : 0)), .bytes = 4);
        if (pad)
        {
            EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = 0);
        }
        EMBED_CALL(byteio.raw, OctetusCfg, .write_span = &w,
                   .src = (const uint8_t *)(SSH_CLIENT_CTX(protocore_ssh_client_span())->qc + i), .bytes = mag);
    }
    else
    {
        protocore_ssh_wr_str(&w, SSH_CLIENT_CTX(protocore_ssh_client_span())->qc,
                             SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len);
    }
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return EMBED_FALSE;
    }
    SshClient.msg.payload = out;
    SshClient.msg.len = w.pos;
    cli_send(protocore_ssh_client_span());
    return SshClient.ok;
}

// ---------------------------------------------------------------------------
// RFC 4253 - the connection, scratch and frame format of the outbound role
// ---------------------------------------------------------------------------

// The client is one connection on one pool entry. Thus its handshake crypto works in the bytes of that entry. That is
// the same borrow as for the wire and the packet MAC.
static void cli_crypto_work(const uint8_t *work)
{
    (void)work;
    ssh_pkt_slot_storage(&ssh_pkt[SSH_CLI_SLOT]);
    SshClient.work = ssh_pkt[SSH_CLI_SLOT].crypto_work;
}

// Algorithm names, in the preference order of the client per category (first = most preferred). The client offers every
// algorithm, and negotiates the ones that the remote server supports. It uses the transport crypto. Thus each primitive
// uses the hardware of the target.
//
// RSA/DH use the MPI unit, and AES/SHA their own units where the HALs drive them. NIST P-256 (ecdh-sha2-nistp256 +
// ecdsa-sha2-nistp256) and curve25519/ed25519 run each field multiply on the single-shot MODMULT of the MPI unit.
// That is where the die has one (crypto/asymmetric/ecdsa and fe25519). On every other die, they run in software.
// ML-KEM-768 runs in software on every variant.
static const char NAME_ED25519[] = "ssh-ed25519";

// Frame @p payload as a binary packet (encrypted after NEWKEYS), and write it to the remote server. The connection
// layer frames its replies into the same wire, and each packet takes the next send sequence number. Thus each packet
// goes through the one framer, and leaves in the order of its number (RFC 4253 sec 6.4).
static void cli_send(const uint8_t *work)
{
    (void)work;
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetworkV.msg.payload = SshClient.msg.payload;
    SshNetworkV.msg.len = SshClient.msg.len;
    SshNetwork.write_msg(protocore_ssh_network_span());
    SshClient.ok = (embed_bool)(SshNetworkV.i32 == 0);
}

// Send the packets that the connection layer framed for the remote server. It frames a reply into the wire, and the
// dialed connection has no worker to drain it. Thus the client drains it on each poll.
static void cli_drain(void)
{
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetwork.tx_drain(protocore_ssh_network_span());
}

// RFC 4254 sec 7.2: the remote server opens a forwarded-tcpip channel for each connection on the forwarded port. The
// client refuses a port that it did not ask for. Else it dials its local service and binds that connection to the
// channel. The port forward then bridges the bytes both ways. The return is 0 to confirm.
//
// To refuse, the return is the negative of the sec 5.1 reason code. A port that the client did not ask for gets
// SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, as the answer of OpenSSH does. A local service that does not dial gets
// SSH_OPEN_CONNECT_FAILED. A connection with no channel gets SSH_OPEN_RESOURCE_SHORTAGE.
static int cli_forwarded_open(uint8_t slot, uint32_t channel, const char *addr, size_t addr_len, uint16_t port)
{
    (void)addr;
    (void)addr_len;
    const SshClientStorage *const client = SSH_CLIENT_CTX(protocore_ssh_client_span());
    if (slot != SSH_CLI_SLOT || port != client->cfg.bind_port)
    {
        return -SSH_OPEN_ADMINISTRATIVELY_PROHIBITED;
    }
    TcpClientV.dial.ipv4 = SSH_CLI_LOCAL_HOST;
    TcpClientV.dial.port = client->cfg.local_port;
    TcpClientV.dial.timeout_ms = PROTOCORE_SSH_FWD_CONNECT_MS;
    TcpClient.open(protocore_tcp_client_span());
    const int cid = TcpClientV.i32;
    PROTOCORE_LOGI(LOG_FWD_OPEN,
                   ((const mmgr_fval[]){MMGR_VU32((uint32_t)client->cfg.local_port), MMGR_VI64((int64_t)cid)}), 2);
    if (cid < 0)
    {
        return -SSH_OPEN_CONNECT_FAILED;
    }
    SshNetworkV.ssh_slot = slot;
    SshNetworkV.stream.channel = channel;
    SshNetworkV.dial.cid = cid;
    SshNetwork.chan_adopt(protocore_ssh_network_span());
    if (SshNetworkV.i32 < 0)
    {
        TcpClientV.cid = cid;
        TcpClient.close(protocore_tcp_client_span()); // no channel entry takes the connection
        return -SSH_OPEN_RESOURCE_SHORTAGE;
    }
    return 0;
}

static void cli_state(const uint8_t *work)
{
    (void)work;
    SshClient.state_of = SSH_CLIENT_CTX(protocore_ssh_client_span())->state;
    return;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
SshClientNs SshClient = {.send = cli_send,
                         .crypto_work = cli_crypto_work,
                         .state = cli_state,
                         .begin = protocore_ssh_client_begin,
                         .poll = protocore_ssh_client_poll,
                         .end = protocore_ssh_client_end};
// ---------------------------------------------------------------------------
// RFC 4254 sec 7.1 - the outbound role's tcpip-forward request
// ---------------------------------------------------------------------------

static embed_bool send_tcpip_forward(void)
{
    uint8_t out[128];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = sizeof(out));
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_GLOBAL_REQUEST);
    protocore_ssh_wr_cstr(&w, "tcpip-forward");
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = 1); // want reply
    protocore_ssh_wr_cstr(&w, SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.bind_addr
                                  ? SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.bind_addr
                                  : "");
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w,
               .value = SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.bind_port, .bytes = 4);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return EMBED_FALSE;
    }
    SshClient.msg.payload = out;
    SshClient.msg.len = w.pos;
    cli_send(protocore_ssh_client_span());
    return SshClient.ok;
}
// ---------------------------------------------------------------------------
// RFC 4252 sec 7 - the outbound role's publickey request
// ---------------------------------------------------------------------------

static embed_bool send_userauth_publickey(void)
{
    const char *user = SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.user;
    uint8_t *work = (SshClient.crypto_work(protocore_ssh_client_span()), SshClient.work);
    uint8_t pub[32];
    Ed25519.pubkey(work, SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.auth_seed, pub);

    // The device's public-key blob: string("ssh-ed25519") || string(pub32).
    uint8_t pkblob[4 + 11 + 4 + 32];
    mmgr_span pw = EMBED_CALL(spat.from, SpatiumCfg, .buf = pkblob, .cap = sizeof(pkblob));
    protocore_ssh_wr_cstr(&pw, NAME_ED25519);
    protocore_ssh_wr_str(&pw, pub, 32);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = pw))
    {
        return EMBED_FALSE;
    }

    // Data to sign (RFC 4252 §7): string(session_id) || the userauth request up to the end of the public-key blob. The
    // "signature present" flag is 1. session_id is 32 or 64 bytes (the -sha512 KEX). Thus the buffer carries
    // SSH_KEXHASH_MAX_LEN of headroom over the 32-byte base.
    size_t sid_len = 0;
    const uint8_t *sid = ssh_session_id(SSH_CLI_SLOT, &sid_len);
    if (sid == NULL)
    {
        return EMBED_FALSE; // no completed exchange: the signature would bind to no session
    }
    uint8_t signed_data[256 + SSH_KEXHASH_MAX_LEN];
    mmgr_span sd = EMBED_CALL(spat.from, SpatiumCfg, .buf = signed_data, .cap = sizeof(signed_data));
    SshAuthV.out_args.w = &sd;
    SshAuthV.userauth.sid = sid;
    SshAuthV.userauth.sid_len = sid_len;
    SshAuthV.userauth.user = user;
    SshAuthV.userauth.service = "ssh-connection";
    SshAuthV.userauth.pk_algo = NAME_ED25519;
    SshAuthV.userauth.pk_blob = pkblob;
    SshAuthV.userauth.pk_len = pw.pos;
    SshAuth.write_publickey_request(protocore_ssh_auth_span());
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = sd))
    {
        return EMBED_FALSE;
    }

    uint8_t sig[64];
    Ed25519.sign(work, SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.auth_seed, signed_data, sd.pos, sig);

    // Signature blob: string("ssh-ed25519") || string(sig64).
    uint8_t sigblob[4 + 11 + 4 + 64];
    mmgr_span sg = EMBED_CALL(spat.from, SpatiumCfg, .buf = sigblob, .cap = sizeof(sigblob));
    protocore_ssh_wr_cstr(&sg, NAME_ED25519);
    protocore_ssh_wr_str(&sg, sig, 64);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = sg))
    {
        return EMBED_FALSE;
    }

    // The full USERAUTH_REQUEST is the signed prefix (minus the session_id) plus the signature.
    uint8_t out[300];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = sizeof(out));
    SshAuthV.out_args.w = &w;
    SshAuthV.userauth.sid = NULL;
    SshAuthV.userauth.sid_len = 0;
    SshAuthV.userauth.user = user;
    SshAuthV.userauth.service = "ssh-connection";
    SshAuthV.userauth.pk_algo = NAME_ED25519;
    SshAuthV.userauth.pk_blob = pkblob;
    SshAuthV.userauth.pk_len = pw.pos;
    SshAuth.write_publickey_request(protocore_ssh_auth_span());
    protocore_ssh_wr_str(&w, sigblob, sg.pos);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return EMBED_FALSE;
    }
    SshClient.msg.payload = out;
    SshClient.msg.len = w.pos;
    SshClient.send(work);
    return SshClient.ok;
}

// ---------------------------------------------------------------------------
// Inbound message dispatch (called by ssh_pkt_recv per verified packet)
// ---------------------------------------------------------------------------

static void cli_msg_handler(uint8_t slot, uint8_t type, const uint8_t *payload, size_t len)
{
    (void)slot;
    // One read can hold more packets after the one that ended the connection. RFC 4253 sec 11.1: an end must not accept
    // data after a DISCONNECT. The failure wiped the pin and the keys. Thus the client drops each later packet.
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->state == PROTOCORE_SSH_CLIENT_FAILED)
    {
        return;
    }
    // RFC 4253 sec 11: legal in every phase. DISCONNECT terminates immediately (11.1). The client consumes IGNORE
    // (11.2), DEBUG (11.3) and UNIMPLEMENTED (11.4), and never answers them.
    if (type == SSH_MSG_DISCONNECT)
    {
        cli_fail("relay sent DISCONNECT");
        return;
    }
    if (type == SSH_MSG_IGNORE || type == SSH_MSG_DEBUG || type == SSH_MSG_UNIMPLEMENTED)
    {
        return;
    }
    // RFC 4252 sec 5.4: the server can send a banner at each time before the authentication succeeds. This end has no
    // screen to show it. Thus the client consumes it, and does not answer it.
    if (type == SSH_MSG_USERAUTH_BANNER)
    {
        return;
    }
    // Set by every arm that consumes the message. The client answers the other messages per RFC 4253 sec 11.4.
    embed_bool handled = EMBED_FALSE;

    // RFC 8308 sec 2.2: a client that offers 'ext-info-c', or a server that offers 'ext-info-s', MUST accept an
    // SSH_MSG_EXT_INFO message from the peer. Its sec 2.4 permits it at two points: after NEWKEYS, and after
    // USERAUTH_SUCCESS. This end offers ext-info-c on every KEXINIT. Thus the client accepts it in each phase. Its sec
    // 2.5: the client ignores an extension that it does not implement, and that is not an error.
    if (type == SSH_MSG_EXT_INFO)
    {
        return;
    }

    // RFC 4253 sec 9: after the connection runs, each end can start a new key exchange at each time. Thus an inbound
    // KEXINIT can also come after the first handshake. Its sec 7.1: a party MUST respond with its own SSH_MSG_KEXINIT
    // message, except when the received SSH_MSG_KEXINIT was already a reply.
    //
    // Staged, and called after the message-type check. As the right operand of `&&`, it must not run for a message that
    // is not a KEXINIT.
    embed_bool kexinit_unexpected = EMBED_FALSE;
    if (type == SSH_MSG_KEXINIT)
    {
        PhaseMachineV.is_args.i = SSH_CLI_SLOT;
        PhaseMachineV.is_args.p = SSH_PHASE_KEXINIT;
        PhaseMachine.is(protocore_ssh_client_span());
        kexinit_unexpected = !PhaseMachineV.ok;
    }
    // The reply goes out first. The parse of the server KEXINIT sends the first message of the exchange, and sec 7.1
    // puts the KEXINIT of each side before that message.
    if (kexinit_unexpected)
    {
        PhaseMachineV.kexinit_needs_reply_args.i = SSH_CLI_SLOT;
        PhaseMachine.kexinit_needs_reply(protocore_ssh_client_span());
        if (PhaseMachineV.ok && !build_kexinit())
        {
            cli_fail("KEXINIT reply send failed");
            return;
        }
        if (!handle_server_kexinit(payload, len))
        {
            cli_fail("KEXINIT negotiation failed");
        }
        return;
    }

    switch (ssh_sess[SSH_CLI_SLOT].phase)
    {
    case SSH_PHASE_KEXINIT:
        if (type == SSH_MSG_KEXINIT)
        {
            handled = EMBED_TRUE;
            if (!handle_server_kexinit(payload, len))
            {
                cli_fail("KEXINIT negotiation failed");
            }
        }
        break;
    case SSH_PHASE_DH_INIT:
        if (type == SSH_MSG_KEXDH_REPLY)
        {
            handled = EMBED_TRUE;
            if (handle_kexdh_reply(payload, len))
            {
                PhaseMachineV.kex_done_args.i = SSH_CLI_SLOT;
                PhaseMachine.kex_done(protocore_ssh_client_span());
            }
            else if (SSH_CLIENT_CTX(protocore_ssh_client_span())->state != PROTOCORE_SSH_CLIENT_FAILED)
            {
                cli_fail("KEXDH_REPLY invalid");
            }
        }
        break;
    case SSH_PHASE_NEWKEYS:
        if (type == SSH_MSG_NEWKEYS)
        {
            handled = EMBED_TRUE;
            // RFC 4253 sec 7.3: a NEWKEYS that ends no key exchange is a protocol error.
            SshTransportV.slot = SSH_CLI_SLOT;
            SshTransport.newkeys_complete(protocore_ssh_transport_span());
            // RFC 4253 sec 9: a key re-exchange does not change the higher protocols. Thus only the first exchange,
            // which ends in SSH_PHASE_SERVICE, starts the login. A later one ends in SSH_PHASE_OPEN.
            if (SshTransportV.i32 != 0)
            {
                cli_fail("NEWKEYS outside a key exchange");
            }
            else if (ssh_sess[SSH_CLI_SLOT].phase == SSH_PHASE_SERVICE && !send_service_request())
            {
                cli_fail("service request send failed");
            }
        }
        break;
    case SSH_PHASE_SERVICE:
        if (type == SSH_MSG_SERVICE_ACCEPT)
        {
            handled = EMBED_TRUE;
            if (send_userauth_publickey())
            {
                PhaseMachineV.service_done_args.i = SSH_CLI_SLOT;
                PhaseMachine.service_done(protocore_ssh_client_span());
            }
            else
            {
                cli_fail("userauth send failed");
            }
        }
        break;
    case SSH_PHASE_AUTH:
        if (type == SSH_MSG_USERAUTH_SUCCESS)
        {
            handled = EMBED_TRUE;
#if PROTOCORE_ENABLE_SSH_ZLIB
            // zlib@openssh.com starts in each direction after this message.
            Comp.on_auth_success(protocore_ssh_comp_span(), SSH_CLI_SLOT);
#endif
            if (send_tcpip_forward())
            {
                PhaseMachineV.auth_done_args.i = SSH_CLI_SLOT;
                PhaseMachine.auth_done(protocore_ssh_client_span());
            }
            else
            {
                cli_fail("tcpip-forward send failed");
            }
        }
        else if (type == SSH_MSG_USERAUTH_FAILURE)
        {
            handled = EMBED_TRUE;
            cli_fail("authentication rejected by the relay");
        }
        break;
    case SSH_PHASE_OPEN: {
        // The client asked for the forward, and has no confirmation until REQUEST_SUCCESS. This end reports that state.
        // The phase is already OPEN, because RFC 4254 sec 7.1 is a channel-layer request. The server can send other
        // messages of the connection layer before its reply, such as a global request of its own (sec 4).
        const embed_bool waiting =
            (embed_bool)(SSH_CLIENT_CTX(protocore_ssh_client_span())->state != PROTOCORE_SSH_CLIENT_UP);
        if (waiting && type == SSH_MSG_REQUEST_SUCCESS)
        {
            handled = EMBED_TRUE;
            SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_UP;
            PROTOCORE_LOGI(
                LOG_FWD_UP,
                ((const mmgr_fval[]){MMGR_VU32((uint32_t)SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.bind_port)}),
                1);
            break;
        }
        if (waiting && type == SSH_MSG_REQUEST_FAILURE)
        {
            handled = EMBED_TRUE;
            cli_fail("relay refused the remote forward");
            break;
        }
        // RFC 4254 messages 80 and above belong to the connection layer, which owns them for both roles. A zero return
        // means that it consumed the message. It frames each reply into the wire, and the drain sends it before the
        // next packet takes a number.
        SshConnectionV.chan.slot = SSH_CLI_SLOT;
        SshConnectionV.msg_type = type;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnection.dispatch(protocore_ssh_connection_span());
        handled = (SshConnectionV.i32 == 0);
        cli_drain();
        break;
    }
    default:
        break;
    }

    // RFC 4253 sec 11.4: an implementation MUST answer an unrecognized message with
    // SSH_MSG_UNIMPLEMENTED, which the transport builds - message 3 and the receive counter are
    // both its.
    if (!handled)
    {
        uint8_t out[SSH_UNIMPLEMENTED_LEN];
        size_t n = 0;
        if (ssh_pkt_unimplemented(SSH_CLI_SLOT, out, &n, sizeof(out)) == 0)
        {
            SshClient.msg.payload = out;
            SshClient.msg.len = n;
            cli_send(protocore_ssh_client_span());
            (void)SshClient.ok;
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

static void protocore_ssh_client_begin(const uint8_t *work)
{
    (void)work;
    const protocore_ssh_client_cfg *cfg = SshClient.cfg;
    if (!cfg || cfg->ipv4 == 0u || !cfg->user || !cfg->auth_seed || !cfg->host_pin)
    {
        SshClient.ok = EMBED_FALSE;
        return;
    }

    protocore_ssh_client_end(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = protocore_ssh_client_span(), .val = 0, .bytes = sizeof(SshClientStorage));
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg = *cfg;
    SshConnectionV.chan.slot = SSH_CLI_SLOT;
    SshConnection.channel_init(protocore_ssh_connection_span()); // the channel table of the bridges of this connection
    SshConnectionV.forwarded_open_cb = cli_forwarded_open;
    SshConnection.set_forwarded_open_cb(protocore_ssh_connection_span());

    // Own a dedicated scratch arena, separate from the worker(s) of the server. The packet decryption borrows from the
    // shared scratch, and that arena is single-accessor-per-task. begin() and poll() run in the same task. Thus a claim
    // of the partition here makes every later decrypt use the own arena of the client.
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);

    uint16_t port = cfg->port ? cfg->port : 22;
    TcpClientV.dial.ipv4 = cfg->ipv4;
    TcpClientV.dial.port = port;
    TcpClientV.dial.timeout_ms = 8000;
    TcpClient.open(protocore_tcp_client_span());
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cid = TcpClientV.i32;
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->cid < 0)
    {
        SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_FAILED;
        SshClient.ok = EMBED_FALSE;
        return;
    }
    // The connection entry is ours for the life of the forward. Thus an inbound accept passes over it.
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetworkV.handle = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
    SshNetworkV.stream.kind = SSH_STREAM_DIALED;
    SshNetwork.claim(protocore_ssh_network_span());
    if (SshNetworkV.i32 != 0)
    {
        TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
        TcpClient.close(protocore_tcp_client_span());
        SSH_CLIENT_CTX(protocore_ssh_client_span())->cid = -1;
        SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_FAILED;
        SshClient.ok = EMBED_FALSE;
        return;
    }

    ssh_transport_init(SSH_CLI_SLOT); // -> SSH_PHASE_IDENT
    ssh_pkt_init(SSH_CLI_SLOT);
    ssh_pkt_set_client(SSH_CLI_SLOT);
#if PROTOCORE_ENABLE_SSH_ZLIB
    Comp.reset(protocore_ssh_comp_span(), SSH_CLI_SLOT); // a new connection starts with no stream
#endif
    ssh_keymat_wipe(SSH_CLI_SLOT);

    // Send our identification string, then our KEXINIT.
    uint8_t banner[SSH_VERSION_MAX + 2];
    size_t n = 0;
    SshTransportV.slot = SSH_CLI_SLOT;
    SshTransportV.out_args.out = banner;
    SshTransportV.out_args.cap = sizeof(banner);
    SshTransport.send_ident(protocore_ssh_transport_span());
    n = SshTransportV.out_args.out_len;
    const int ident = SshTransportV.i32;
    TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
    TcpClientV.io.data = banner;
    TcpClientV.io.len = n;
    TcpClient.send(protocore_tcp_client_span());
    if (ident != 0 || !TcpClientV.ok)
    {
        cli_fail("banner send failed");
        SshClient.ok = EMBED_FALSE;
        return;
    }
    SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_CONNECTING;
    Clock.millis(Clock.internal);
    SSH_CLIENT_CTX(protocore_ssh_client_span())->deadline_ms = Clock.ms + 15000;
    SshClient.ok = EMBED_TRUE;
    return;
}

static void protocore_ssh_client_poll(const uint8_t *work)
{
    (void)work;
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->cid < 0 ||
        SSH_CLIENT_CTX(protocore_ssh_client_span())->state == PROTOCORE_SSH_CLIENT_IDLE ||
        SSH_CLIENT_CTX(protocore_ssh_client_span())->state == PROTOCORE_SSH_CLIENT_FAILED)
    {
        return;
    }

    TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
    TcpClient.is_closed(protocore_tcp_client_span());
    const embed_bool peer_closed = TcpClientV.ok;
    TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
    TcpClient.available(protocore_tcp_client_span());
    if (peer_closed && TcpClientV.n == 0)
    {
        cli_fail("relay closed the connection");
        return;
    }
    // The caller can poll in a loop of its own, with no dispatch pass in it. Thus this poll takes the reading.
    Clock.millis(Clock.internal);
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->state == PROTOCORE_SSH_CLIENT_CONNECTING &&
        (int32_t)(Clock.ms - SSH_CLIENT_CTX(protocore_ssh_client_span())->deadline_ms) > 0)
    {
        cli_fail("handshake timed out");
        return;
    }

    uint8_t buf[1024];
    TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
    TcpClientV.io.buf = buf;
    TcpClientV.io.cap = sizeof(buf);
    TcpClient.read(protocore_tcp_client_span());
    size_t got = TcpClientV.n;
    if (got)
    {
        size_t off = 0;
        PhaseMachineV.admits_ident_args.i = SSH_CLI_SLOT;
        PhaseMachine.admits_ident(work);
        if (PhaseMachineV.ok)
        {
            int ident = ssh_transport_version_exchange_recv(SSH_CLI_SLOT, buf, got, &off);
            if (ident < 0)
            {
                cli_fail("relay identification string invalid");
                return;
            }
            if (ident == 1 && !build_kexinit())
            {
                cli_fail("KEXINIT send failed");
                return;
            }
        }
        if (off < got && SSH_CLIENT_CTX(protocore_ssh_client_span())->state != PROTOCORE_SSH_CLIENT_FAILED &&
            ssh_pkt_recv(SSH_CLI_SLOT, buf + off, got - off, cli_msg_handler, &ssh_sess[SSH_CLI_SLOT].in) != 0)
        {
            cli_fail("packet error (MAC / framing)");
        }
    }

    // A drop of the connection in the receive path above leaves nothing to pump and nothing to send.
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->state == PROTOCORE_SSH_CLIENT_UP)
    {
        SshConnectionV.fwd.slot = SSH_CLI_SLOT;
        SshConnection.forward_pump(protocore_ssh_connection_span());
    }
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->state != PROTOCORE_SSH_CLIENT_FAILED)
    {
        cli_drain();
    }
}

static void protocore_ssh_client_end(const uint8_t *work)
{
    (void)work;
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetwork.chan_close_all(protocore_ssh_network_span());
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->cid >= 0)
    {
        TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
        TcpClient.close(protocore_tcp_client_span());
    }
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetwork.release(protocore_ssh_network_span());
    ssh_keymat_wipe(SSH_CLI_SLOT);
    cli_wipe();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = protocore_ssh_client_span(), .val = 0, .bytes = sizeof(SshClientStorage));
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cid = -1;
    SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_IDLE;
}

static void cli_fail(const char *why)
{
    PROTOCORE_LOGW(LOG_FWD_FAIL, ((const mmgr_fval[]){MMGR_VSTR(why)}), 1);
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetwork.chan_close_all(protocore_ssh_network_span());
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->cid >= 0)
    {
        TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
        TcpClient.close(protocore_tcp_client_span());
    }
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetwork.release(protocore_ssh_network_span());
    ssh_keymat_wipe(SSH_CLI_SLOT);
    cli_wipe();
    // The wipe sets each field to zero. The state and the connection follow it. Thus a program reads FAILED and dials
    // again, and a later poll finds no connection.
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cid = -1;
    SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_FAILED;
}

// Wipe the state of the client. The KEX private, its public, the hybrid decapsulation key and the session id are all
// here for the life of one connection.
static void cli_wipe(void)
{
    mmgr_buf_zero(protocore_ssh_client_span(), sizeof(SshClientStorage));
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_CLIENT
