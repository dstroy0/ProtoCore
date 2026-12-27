// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file client.c
 * @brief The client engine: RFC 4253 handshake, RFC 4252 auth, RFC 4254 channels, outbound.
 */

#include "protocore_config.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH_CLIENT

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
#include "src/crypto/asymmetric/dh_group14.h" // dh_group14: diffie-hellman-group14-sha256
#include "src/crypto/asymmetric/ecdh_p256.h"  // ecdh_p256: ecdh-sha2-nistp256
#include "src/crypto/asymmetric/ed25519.h"    // ed25519: the login key
#include "src/crypto/asymmetric/x25519.h"     // x25519: curve25519-sha256 and the two hybrids
#include "src/sha256.h"                       // sha256: the pin of the host key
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
#include "src/crypto/pqc/ml_kem.h" // ml_kem: mlkem768x25519-sha256
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
#include "src/crypto/pqc/sntrup761.h" // sntrup761: sntrup761x25519-sha512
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

// The longest login request without its signature. A user name that makes it longer fails the login.
#define SSH_CLI_REQUEST_MAX 256u

typedef struct
{
    protocore_ssh_client_cfg cfg;
    protocore_ssh_client_state state;

    int cid; ///< TCP connection to the remote server (protocore_client), or -1.
    embed_u32 deadline_ms;

    SshKexAlg kex;         ///< negotiated key exchange.
    SshHostkeyAlg hostkey; ///< negotiated host-key / signature type.
    embed_u8 cipher;       ///< negotiated SSH_CIPHER_*.
    embed_u8 mac;          ///< negotiated SSH_MAC_* (used only when cipher == aes256-ctr).

    embed_u8 kex_priv[32]; ///< our KEX private: X25519 scalar / P-256 d / DH exponent (wiped after K).
    embed_u8 qc[256];      ///< our KEX public Q_C: 32 (curve/hybrid X25519) / 65 (ecdh) / 256 (DH e, big-endian).
    embed_word qc_len;
#if PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_SSH_SNTRUP761
    // Hybrid decapsulation key. It lasts from C_INIT (KeyGen) to S_REPLY (Decaps) across round-trips. Thus it cannot be
    // in the per-dispatch scratch arena. A session negotiates only one hybrid. Thus the dk of ML-KEM and the sk of
    // sntrup761 share storage.
    //
    // Each embeds its public key (ek at [1152..], pk at IDEMIP_SNTRUP761_SECRET_AT_PUBLIC). Thus the C_INIT /
    // exchange-hash reconstruct it from here, and the code does not store it two times.
    union {
#if PROTOCORE_ENABLE_PQC_KEX
        embed_u8 mlkem_dk[IDEMIP_ML_KEM_SECRET_LEN];
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
        embed_u8 sntrup_sk[IDEMIP_SNTRUP761_SECRET_LEN];
#endif
    } hyb;
#endif

} SshClientStorage;

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(SSH_CLIENT_OFF_CTX + EMBED_SIZEOF(SshClientStorage) <= PROTOCORE_SSH_CLIENT_BORROW,
                    "PROTOCORE_SSH_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    SSH_CLIENT_OFF_CTX % EMBED_ALIGNOF(SshClientStorage) == 0,
    "SSH_CLIENT_OFF_CTX is not a multiple of alignof(SshClientStorage) - SSH_CLIENT_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SSH_CLIENT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SshClientStorage *)(const void *)((w) + SSH_CLIENT_OFF_CTX),                          \
        default: (SshClientStorage *)(void *)((w) + SSH_CLIENT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_SSH_CLIENT_BORROW persistent bytes
} SshClientOwnCtx;
static SshClientOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_client_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_CLIENT_BORROW));
LocusCarcerum(ssh_client_span_site, MMGR_MAXIMUM_SECURITY(ssh_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_client_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_secure_persist_from(&ssh_client_span_site.ssh_client_span_cells,
                                                               PROTOCORE_SSH_CLIENT_BORROW);
    }
    return s_own.span;
}

// The client engine is one translation unit. Their definitions are below, in dependency order.
static void cli_send(const embed_u8 *work);
static void cli_crypto_work(const embed_u8 *work);
static void protocore_ssh_client_begin(const embed_u8 *work);
static void protocore_ssh_client_poll(const embed_u8 *work);
static void protocore_ssh_client_end(const embed_u8 *work);
static void cli_fail(const char *why);
static void cli_pass_end(void);
static embed_bool cli_started(void);
static embed_bool build_kexinit(void);
static embed_bool build_kex_public(void);
static embed_bool compute_k(const embed_u8 *srv_pub, embed_u32 srv_pub_len, embed_u8 k_be[256]);
static embed_bool send_service_request(void);
static embed_bool handle_server_kexinit(const embed_u8 *p, embed_word len);
static embed_bool handle_kexdh_reply(const embed_u8 *p, embed_word len);
static void cli_wipe(void);

// ---------------------------------------------------------------------------
// RFC 4253 sec 10 - the outbound role's service request
// ---------------------------------------------------------------------------

static embed_bool send_service_request(void)
{
    embed_u8 out[1 + 4 + 12];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = EMBED_SIZEOF(out));
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_SERVICE_REQUEST);
    protocore_ssh_wr_cstr(&w, "ssh-userauth"); // 12 characters, which the size above counts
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
static embed_bool compute_k(const embed_u8 *srv_pub, embed_u32 srv_pub_len, embed_u8 k_be[256])
{
    SshKexEphemeral e = {.alg = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex,
                         .priv = SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv,
                         .hybrid_sk = EMBED_NULL};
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

static embed_bool handle_kexdh_reply(const embed_u8 *p, embed_word len)
{
    Rd r = {p, len, 0, EMBED_TRUE};
    (void)protocore_ssh_rd_u8(&r); // the message number, which selected this function
    embed_u32 ks_len;
    const embed_u8 *ks = protocore_ssh_rd_string(&r, &ks_len); // K_S host-key blob
    embed_u32 sp_len;
    const embed_u8 *srv_pub = protocore_ssh_rd_string(&r, &sp_len); // Q_S (string) or f (mpint)
    embed_u32 sig_len;
    const embed_u8 *sig = protocore_ssh_rd_string(&r, &sig_len); // signature blob
    if (!r.ok)
    {
        return EMBED_FALSE;
    }

    // Pin the remote server by the SHA-256 fingerprint of its host-key blob (type-agnostic, as known_hosts is).
    embed_u8 *fwork = (cli_crypto_work(protocore_ssh_client_span()), SshClient.work);
    embed_u8 fp[32];
    sha256.begin(fwork);
    sha256.take(fwork, ks, ks_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fp, .src = sha256.finish(fwork), .bytes = IDEMIP_SHA256_LEN);
    if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = fp, .other = SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.host_pin,
                   .bytes = 32) != 0)
    {
        cli_fail("relay host key does not match the pin");
        return EMBED_FALSE;
    }

    embed_u8 k_be[256];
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
    const embed_u8 *k_hash = k_be;
    embed_word k_hash_len = 256;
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
    embed_u8 H[SSH_KEXHASH_MAX_LEN];
    embed_word h_len = 0;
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
    SshTransport.exchange_hash(protocore_ssh_transport_span()); // it refuses only an entry past the pool
    h_len = SshTransportV.kexhash.hash_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = H, .src = SshTransportV.kexhash.hash, .bytes = h_len);

    if (!ssh_hostkey_verify(SSH_CLI_SLOT, ks, ks_len, sig, sig_len, H, h_len))
    {
        mmgr_buf_zero(k_be, EMBED_SIZEOF(k_be));
        cli_fail("relay signature verification failed");
        return EMBED_FALSE;
    }

    // RFC 4253 sec 7.2: the first exchange's H becomes the session identifier, which the transport
    // owns for both roles.
    ssh_session_id_latch(SSH_CLI_SLOT, H, h_len);
    embed_word sid_len = 0;
    const embed_u8 *sid = ssh_session_id(SSH_CLI_SLOT, &sid_len); // the latch above gave it a value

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
    mmgr_buf_zero(k_be, EMBED_SIZEOF(k_be));
    mmgr_buf_zero(SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv,
                  EMBED_SIZEOF(((SshClientStorage *)0)->kex_priv));
#if PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_SSH_SNTRUP761
    mmgr_buf_zero((embed_u8 *)&SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb,
                  EMBED_SIZEOF(((SshClientStorage *)0)->hyb));
#endif

    embed_u8 nk = SSH_MSG_NEWKEYS;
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
    embed_u8 *const out = Ssh.conn_slot(protocore_ssh_span(), SSH_CLI_SLOT) + SSH_OFF_KEXINIT;
    embed_word n = 0;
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

// Draw the X25519 scalar of this end and make Q_C from it. A full secure pool gives EMBED_FALSE.
static embed_bool build_x25519_public(void)
{
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_X25519_WORK_BYTES);
    const embed_bool drawn =
        (embed_bool)(cell != EMBED_NULL &&
                     protocore_rng_octets(SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv, 32u));
    if (drawn)
    {
        x25519.public_key(cell, SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv,
                          SSH_CLIENT_CTX(protocore_ssh_client_span())->qc);
        SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = 32;
    }
    protocore_ssh_work_end(cell);
    return drawn;
}

// Generate our KEX ephemeral for the negotiated method and build Q_C / e into
// SSH_CLIENT_CTX(protocore_ssh_client_span())->qc.
static embed_bool build_kex_public(void)
{
    embed_bool made = EMBED_FALSE;
    switch (SSH_CLIENT_CTX(protocore_ssh_client_span())->kex)
    {
    case SSH_KEX_CURVE25519:
        return build_x25519_public();
    case SSH_KEX_ECDH_NISTP256: {
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ECDH_P256_WORK_BYTES);
        made =
            (embed_bool)(cell != EMBED_NULL && ecdh_p256.generate(cell, protocore_rng_octets,
                                                                  SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv,
                                                                  SSH_CLIENT_CTX(protocore_ssh_client_span())->qc));
        protocore_ssh_work_end(cell);
        SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = IDEMIP_ECDH_P256_PUBLIC_LEN;
        return made;
    }
    case SSH_KEX_DH_GROUP14: {
        // e = g^x mod p, g = 2 (RFC 3526 group 14). x is a 256-bit exponent.
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_DH_GROUP14_WORK_BYTES);
        made = (embed_bool)(cell != EMBED_NULL &&
                            protocore_rng_octets(SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv, 32u) &&
                            dh_group14.public_key(cell, SSH_CLIENT_CTX(protocore_ssh_client_span())->kex_priv, 32u,
                                                  SSH_CLIENT_CTX(protocore_ssh_client_span())->qc));
        protocore_ssh_work_end(cell);
        SSH_CLIENT_CTX(protocore_ssh_client_span())->qc_len = IDEMIP_DH_GROUP14_LEN;
        return made;
    }
#if PROTOCORE_ENABLE_PQC_KEX
    case SSH_KEX_MLKEM768_X25519: {
        // ML-KEM-768 keypair (dk kept for Decaps; dk embeds ek) + an X25519 ephemeral. The code assembles C_INIT (ek ||
        // Q_C) at send time. Q_C is in qc[0..31].
        embed_u8 *const ek =
            (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(IDEMIP_ML_KEM_PUBLIC_LEN, protocore_plain_owner());
        if (!ek)
        {
            return EMBED_FALSE;
        }
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ML_KEM_WORK_BYTES);
        made = (embed_bool)(cell != EMBED_NULL &&
                            ml_kem.generate(cell, protocore_rng_octets, ek,
                                            SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.mlkem_dk));
        protocore_ssh_work_end(cell);
        protocore_plain_guard()->buf_release(ek, protocore_plain_owner()); // mlkem_dk has a copy of ek
        return (embed_bool)(made && build_x25519_public());
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    case SSH_KEX_SNTRUP761_X25519: {
        // sntrup761 keypair (sk kept for Decaps; sk embeds pk) + an X25519 ephemeral. The code assembles C_INIT (pk ||
        // Q_C) at send time from sk. Q_C is in qc[0..31]. The code needs pk only for a short time here, because sk
        // embeds a copy. Thus it borrows the scratch arena.
        embed_u8 *pk = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(IDEMIP_SNTRUP761_PUBLIC_LEN,
                                                                                protocore_plain_owner());
        if (!pk)
        {
            return EMBED_FALSE;
        }
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_SNTRUP761_WORK_BYTES);
        made = (embed_bool)(cell != EMBED_NULL &&
                            sntrup761.generate(cell, protocore_rng_octets, pk,
                                               SSH_CLIENT_CTX(protocore_ssh_client_span())->hyb.sntrup_sk));
        protocore_ssh_work_end(cell);
        protocore_plain_guard()->buf_release(pk, protocore_plain_owner());
        return (embed_bool)(made && build_x25519_public());
    }
#endif
    default:
        // A key exchange that this build leaves out has no public value.
        break;
    }
    return EMBED_FALSE;
}

#if PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_SSH_SNTRUP761
// Send KEX_HYBRID_INIT (message 30): string(C_INIT), where C_INIT is the @p kem_len octets of the KEM public key at
// @p kem_pub, and then the X25519 public key. The exchange hash takes C_INIT from cpub.
static embed_bool send_hybrid_init(const embed_u8 *kem_pub, embed_word kem_len)
{
    SshSession *const hs = &ssh_sess[SSH_CLI_SLOT];
    const embed_word clen = kem_len + 32u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub, .src = kem_pub, .bytes = kem_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub + kem_len, .src = SSH_CLIENT_CTX(protocore_ssh_client_span())->qc,
               .bytes = 32);
    hs->cpub_len = (embed_u16)clen; // Explicit cast narrows the length, which is less than 1300
    // The message does not fit a buffer on the stack. Thus it goes into the temporary tier for this call.
    const embed_word plen = 1u + 4u + clen;
    embed_u8 *const out = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(plen, protocore_plain_owner());
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = plen);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXDH_INIT);
    protocore_ssh_wr_str(&w, hs->cpub, clen);
    SshClient.msg.payload = out;
    SshClient.msg.len = w.pos;
    cli_send(protocore_ssh_client_span());
    protocore_plain_guard()->buf_release(out, protocore_plain_owner());
    return SshClient.ok;
}
#endif

// Parse the server KEXINIT, negotiate every category, store I_S, and send KEXDH_INIT.
static embed_bool handle_server_kexinit(const embed_u8 *p, embed_word len)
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
    SshClientStorage *const client = SSH_CLIENT_CTX(protocore_ssh_client_span());
    SshSession *const hs = &ssh_sess[SSH_CLI_SLOT];
    client->kex = hs->kex_alg;
    client->hostkey = hs->hostkey_alg;
    client->cipher = hs->cipher_alg_s2c;
    client->mac = hs->mac_alg_s2c;

    if (!build_kex_public())
    {
        return EMBED_FALSE;
    }

#if PROTOCORE_ENABLE_PQC_KEX
    if (client->kex == SSH_KEX_MLKEM768_X25519)
    {
        // The encapsulation key follows the 1152 octets of dk_pke in the decapsulation key.
        return send_hybrid_init(client->hyb.mlkem_dk + 1152, IDEMIP_ML_KEM_PUBLIC_LEN);
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    if (client->kex == SSH_KEX_SNTRUP761_X25519)
    {
        return send_hybrid_init(client->hyb.sntrup_sk + IDEMIP_SNTRUP761_SECRET_AT_PUBLIC, IDEMIP_SNTRUP761_PUBLIC_LEN);
    }
#endif

    // KEXDH_INIT (msg 30): string(Q_C) for curve/ecdh, mpint(e) for DH. The exchange hash takes the value as it is
    // here, before each encoding.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hs->cpub, .src = client->qc, .bytes = client->qc_len);
    hs->cpub_len = (embed_u16)client->qc_len; // Explicit cast narrows the length, which is 256 at most

    embed_u8
        out[1 + 4 + 1 + EMBED_SIZEOF(client->qc)]; // the longest value is an mpint of 256 octets with its sign octet
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = EMBED_SIZEOF(out));
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXDH_INIT);
    if (client->kex == SSH_KEX_DH_GROUP14)
    {
        protocore_ssh_wr_mpint(&w, client->qc, client->qc_len);
    }
    else
    {
        protocore_ssh_wr_str(&w, client->qc, client->qc_len);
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
static void cli_crypto_work(const embed_u8 *work)
{
    (void)work;
    ssh_pkt_slot_storage(&ssh_pkt[SSH_CLI_SLOT]);
    SshClient.work = ssh_pkt[SSH_CLI_SLOT].crypto_work;
}

// Algorithm names, in the preference order of the client per category (first = most preferred). The client offers every
// algorithm, and negotiates the ones that the remote server supports. It uses the transport crypto. Thus each primitive
// uses the hardware of the target.
//
// idemIP has each primitive. The engine tables of the port give it the SHA block and the AES block of the die. They
// also give it the products of RSA, group 14 and P-256. The curves 25519 and ML-KEM-768 run in software on every die.
static const char NAME_ED25519[] = "ssh-ed25519";

// Frame @p payload as a binary packet (encrypted after NEWKEYS), and write it to the remote server. The connection
// layer frames its replies into the same wire, and each packet takes the next send sequence number. Thus each packet
// goes through the one framer, and leaves in the order of its number (RFC 4253 sec 6.4).
static void cli_send(const embed_u8 *work)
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
// channel. It then returns PROTOCORE_SSH_FORWARD_OPENING. The pump confirms the channel after the connect, and bridges
// the bytes both ways.
//
// To refuse, the return is the negative of the sec 5.1 reason code. A port that the client did not ask for gets
// SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, as the answer of OpenSSH does. A local service that does not dial gets
// SSH_OPEN_CONNECT_FAILED.
static int cli_forwarded_open(embed_u8 slot, embed_u32 channel, const char *addr, embed_word addr_len, embed_u16 port)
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
                   ((const mmgr_fval[]){MMGR_VU32((embed_u32)client->cfg.local_port), MMGR_VI64((embed_i64)cid)}), 2);
    if (cid < 0)
    {
        return -SSH_OPEN_CONNECT_FAILED;
    }
    SshNetworkV.ssh_slot = slot;
    SshNetworkV.stream.channel = channel;
    SshNetworkV.dial.cid = cid;
    SshNetwork.chan_adopt(protocore_ssh_network_span()); // the channel is in the table, and thus this cannot fail
    return PROTOCORE_SSH_FORWARD_OPENING;
}

static void cli_state(const embed_u8 *work)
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
    embed_u8 out[128];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = EMBED_SIZEOF(out));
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
    embed_u8 pub[32];
    embed_u8 *const key_work = protocore_ssh_work_take(IDEMIP_ED25519_WORK_BYTES);
    if (key_work == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ed25519.public_key(key_work, SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.auth_seed, pub);
    protocore_ssh_work_end(key_work);

    // The device's public-key blob: string("ssh-ed25519") || string(pub32).
    embed_u8 pkblob[4 + 11 + 4 + 32];
    mmgr_span pw = EMBED_CALL(spat.from, SpatiumCfg, .buf = pkblob, .cap = EMBED_SIZEOF(pkblob));
    protocore_ssh_wr_cstr(&pw, NAME_ED25519);
    protocore_ssh_wr_str(&pw, pub, 32); // the size above counts the name and the key

    // Data to sign (RFC 4252 §7): string(session_id) || the userauth request up to the end of the public-key blob. The
    // "signature present" flag is 1. session_id is 32 or 64 bytes (the -sha512 KEX). Thus the buffer carries
    // SSH_KEXHASH_MAX_LEN of headroom over the 32-byte base.
    embed_word sid_len = 0;
    const embed_u8 *sid = ssh_session_id(SSH_CLI_SLOT, &sid_len); // the phase SERVICE comes only after an exchange
    embed_u8 signed_data[SSH_CLI_REQUEST_MAX + 4 + SSH_KEXHASH_MAX_LEN];
    mmgr_span sd = EMBED_CALL(spat.from, SpatiumCfg, .buf = signed_data, .cap = EMBED_SIZEOF(signed_data));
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

    embed_u8 sig[64];
    embed_u8 *const sign_work = protocore_ssh_work_take(IDEMIP_ED25519_WORK_BYTES);
    if (sign_work == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ed25519.sign(sign_work, SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.auth_seed, signed_data, sd.pos, sig);
    protocore_ssh_work_end(sign_work);

    // Signature blob: string("ssh-ed25519") || string(sig64).
    embed_u8 sigblob[4 + 11 + 4 + 64];
    mmgr_span sg = EMBED_CALL(spat.from, SpatiumCfg, .buf = sigblob, .cap = EMBED_SIZEOF(sigblob));
    protocore_ssh_wr_cstr(&sg, NAME_ED25519);
    protocore_ssh_wr_str(&sg, sig, 64); // the size above counts the name and the signature

    // The full USERAUTH_REQUEST is the signed prefix (minus the session_id) plus the signature. The prefix fits,
    // because the signed data above has the same bound for it.
    embed_u8 out[SSH_CLI_REQUEST_MAX + 4 + EMBED_SIZEOF(sigblob)];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = EMBED_SIZEOF(out));
    SshAuthV.out_args.w = &w;
    SshAuthV.userauth.sid = EMBED_NULL;
    SshAuthV.userauth.sid_len = 0;
    SshAuthV.userauth.user = user;
    SshAuthV.userauth.service = "ssh-connection";
    SshAuthV.userauth.pk_algo = NAME_ED25519;
    SshAuthV.userauth.pk_blob = pkblob;
    SshAuthV.userauth.pk_len = pw.pos;
    SshAuth.write_publickey_request(protocore_ssh_auth_span());
    protocore_ssh_wr_str(&w, sigblob, sg.pos);
    SshClient.msg.payload = out;
    SshClient.msg.len = w.pos;
    SshClient.send(protocore_ssh_client_span());
    return SshClient.ok;
}

// ---------------------------------------------------------------------------
// Inbound message dispatch (called by ssh_pkt_recv per verified packet)
// ---------------------------------------------------------------------------

static void cli_msg_handler(embed_u8 slot, embed_u8 type, const embed_u8 *payload, embed_word len)
{
    (void)slot;
    // One read can hold more packets after the one that ended the connection. RFC 4253 sec 11.1: an end must not accept
    // data after a DISCONNECT. Thus the client drops each later packet.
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
            // RFC 4253 sec 7.3: a NEWKEYS that ends no key exchange is a protocol error. The phase of this case admits
            // it.
            SshTransportV.slot = SSH_CLI_SLOT;
            SshTransport.newkeys_complete(protocore_ssh_transport_span());
            // RFC 4253 sec 9: a key re-exchange does not change the higher protocols. Thus only the first exchange,
            // which ends in SSH_PHASE_SERVICE, starts the login. A later one ends in SSH_PHASE_OPEN.
            if (ssh_sess[SSH_CLI_SLOT].phase == SSH_PHASE_SERVICE && !send_service_request())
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
                ((const mmgr_fval[]){MMGR_VU32((embed_u32)SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg.bind_port)}),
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
        embed_u8 out[SSH_UNIMPLEMENTED_LEN];
        embed_word n = 0;
        (void)ssh_pkt_unimplemented(SSH_CLI_SLOT, out, &n,
                                    EMBED_SIZEOF(out)); // it refuses only a buffer that is too small
        SshClient.msg.payload = out;
        SshClient.msg.len = n;
        cli_send(protocore_ssh_client_span());
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

static void protocore_ssh_client_begin(const embed_u8 *work)
{
    (void)work;
    const protocore_ssh_client_cfg *cfg = SshClient.cfg;
    if (!cfg || cfg->ipv4 == 0u || !cfg->user || !cfg->auth_seed || !cfg->host_pin)
    {
        SshClient.ok = EMBED_FALSE;
        return;
    }

    protocore_ssh_client_end(work); // it leaves the whole state empty
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cfg = *cfg;
    SshConnectionV.chan.slot = SSH_CLI_SLOT;
    SshConnection.channel_init(protocore_ssh_connection_span()); // the channel table of the bridges of this connection
    SshConnectionV.forwarded_open_cb = cli_forwarded_open;
    SshConnection.set_forwarded_open_cb(protocore_ssh_connection_span());

    // Own a dedicated scratch arena, separate from the worker(s) of the server. The packet decryption borrows from the
    // shared scratch, and that arena is single-accessor-per-task. begin() and poll() run in the same task. Thus a claim
    // of the partition here makes every later decrypt use the own arena of the client.
    protocore_worker_set_self(PROTOCORE_GHOST_WORKER_SLOT);

    embed_u16 port = cfg->port ? cfg->port : 22;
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
    embed_u8 banner[SSH_VERSION_MAX + 2];
    embed_word n = 0;
    SshTransportV.slot = SSH_CLI_SLOT;
    SshTransportV.out_args.out = banner;
    SshTransportV.out_args.cap = EMBED_SIZEOF(banner);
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
        cli_pass_end();
        SshClient.ok = EMBED_FALSE;
        return;
    }
    SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_CONNECTING;
    Clock.millis(Clock.internal);
    SSH_CLIENT_CTX(protocore_ssh_client_span())->deadline_ms = Clock.ms + 15000;
    SshClient.ok = EMBED_TRUE;
    return;
}

// Move the connection one step: its time limit, the octets that arrived, its channels, and its frames.
static void cli_pass(const embed_u8 *work)
{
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
        (embed_i32)(Clock.ms - SSH_CLIENT_CTX(protocore_ssh_client_span())->deadline_ms) > 0)
    {
        cli_fail("handshake timed out");
        return;
    }

    embed_u8 buf[1024];
    TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
    TcpClientV.io.buf = buf;
    TcpClientV.io.cap = EMBED_SIZEOF(buf);
    TcpClient.read(protocore_tcp_client_span());
    embed_word got = TcpClientV.n;
    if (got)
    {
        embed_word off = 0;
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
        // The messages that wait go to their channels, and each channel gets the window that its socket has room for.
        SshConnectionV.chan.slot = SSH_CLI_SLOT;
        SshConnection.resume(protocore_ssh_connection_span());
        if (SshConnectionV.i32 != 0)
        {
            cli_fail("relay channel message invalid");
            return;
        }
        SshConnectionV.fwd.slot = SSH_CLI_SLOT;
        SshConnection.forward_pump(protocore_ssh_connection_span());
    }
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->state != PROTOCORE_SSH_CLIENT_FAILED)
    {
        cli_drain();
    }
}

static void protocore_ssh_client_poll(const embed_u8 *work)
{
    if (cli_started())
    {
        cli_pass(work);
        cli_pass_end();
    }
}

// True while the client holds a connection, the SSH entry and the keys in it. Before the first begin and after a
// failure it holds none of them. The client connection 0 and the SSH entry 0 then belong to another module.
static embed_bool cli_started(void)
{
    const protocore_ssh_client_state state = SSH_CLIENT_CTX(protocore_ssh_client_span())->state;
    return (embed_bool)(state == PROTOCORE_SSH_CLIENT_CONNECTING || state == PROTOCORE_SSH_CLIENT_UP);
}

// Close the channels and the connection, wipe the SSH entry, and give it back. No packet is in work at this point.
static void cli_drop(void)
{
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetwork.chan_close_all(protocore_ssh_network_span());
    TcpClientV.cid = SSH_CLIENT_CTX(protocore_ssh_client_span())->cid;
    TcpClient.close(protocore_tcp_client_span());
    ssh_conn_wipe(SSH_CLI_SLOT); // another worker can claim the entry after its release
    SshNetworkV.ssh_slot = SSH_CLI_SLOT;
    SshNetwork.release(protocore_ssh_network_span());
}

// The end of a pass. A connection that failed in the pass goes away here.
static void cli_pass_end(void)
{
    if (SSH_CLIENT_CTX(protocore_ssh_client_span())->state != PROTOCORE_SSH_CLIENT_FAILED)
    {
        return;
    }
    cli_drop();
    cli_wipe();
    // The wipe sets each field to zero. The state and the connection follow it. Thus a program reads FAILED and dials
    // again, and a later poll finds no connection.
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cid = -1;
    SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_FAILED;
}

static void protocore_ssh_client_end(const embed_u8 *work)
{
    (void)work;
    if (cli_started())
    {
        cli_drop();
    }
    cli_wipe();
    SSH_CLIENT_CTX(protocore_ssh_client_span())->cid = -1;
    SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_IDLE;
}

// The connection failed. Its packet can still be in work. Thus the end of the pass gives the connection back.
static void cli_fail(const char *why)
{
    PROTOCORE_LOGW(LOG_FWD_FAIL, ((const mmgr_fval[]){MMGR_VSTR(why)}), 1);
    SSH_CLIENT_CTX(protocore_ssh_client_span())->state = PROTOCORE_SSH_CLIENT_FAILED;
}

// Wipe the state of the client. The KEX private, its public, the hybrid decapsulation key and the session id are all
// here for the life of one connection.
static void cli_wipe(void)
{
    mmgr_buf_zero(protocore_ssh_client_span(), EMBED_SIZEOF(SshClientStorage));
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH_CLIENT
