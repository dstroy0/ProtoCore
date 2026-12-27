// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file transport.c
 * @brief RFC 4253: identification exchange, algorithm negotiation, key exchange, binary packet.
 */

#include "endian/endian.h"
#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

#include "cellularum_laboro/cellularum_laboro.h" // Uses cellul.len / cellul.eq - the bounded string verbs.
#include "crypto/rng/rng.h"                      // Uses protocore_rand_fill.
#include "endian/endian.h"                       // The octets of a number (magna_extremitas).
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/auth/auth.h" // Uses ssh_auth_dispatch().
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/network/network.h"               // SshNetwork.emit().
#include "network_drivers/presentation/ssh/ssh.h"                           // Uses ssh_conn_slot() + the memory map.
#include "network_drivers/presentation/ssh/transport/extension/extension.h" // Uses ssh_extinfo_build().
#include "network_drivers/presentation/ssh/transport/ssh_kexhash/ssh_kexhash.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h" // Uses ssh_rsa_encode_pubkey/sign, ssh_host_pubkey, SSH_RSA_*.
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // The byte verbs of a frame (byteio, protocore_ssh_read_string_at).
#include "server/clock/clock.h"                                // Uses protocore_millis() (re-key timer).
#include "server/core/worker/worker.h" // Uses temporary_buf_alloc - host-key staging off the worker stack.
#include "src/common.h"                // The compare in constant time (span.eq).
#include "src/crypto/aead/aes_gcm.h"
#include "src/crypto/aead/chacha20_poly1305_ssh.h"
#include "src/crypto/asymmetric/dh_group14.h" // The method diffie-hellman-group14-sha256.
#include "src/crypto/asymmetric/ecdh_p256.h"  // The method ecdh-sha2-nistp256.
#include "src/crypto/asymmetric/ecdsa_p256.h" // The ecdsa-sha2-nistp256 keys (ecdsa_p256).
#include "src/crypto/asymmetric/ed25519.h"    // The ssh-ed25519 keys (ed25519).
#include "src/crypto/asymmetric/rsa.h"        // The rsa-sha2-256 and rsa-sha2-512 checks (rsa).
#include "src/crypto/asymmetric/x25519.h"     // The method curve25519-sha256 and the two hybrids.
#include "src/crypto/cipher/aes_ctr.h"
#include "src/crypto/cipher/chacha20.h"
#include "src/crypto/hash/sha512.h"
#include "src/sha256.h"
#include "verba_scribo/verba_scribo.h" // The frame builder (verba_scribo).

#if PROTOCORE_ENABLE_PQC_KEX
#include "src/crypto/pqc/ml_kem.h" // The hybrid of the server and of the client (ml_kem).
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
#include "src/crypto/pqc/sntrup761.h" // The hybrid of the server and of the client (sntrup761).
#endif
#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h" // Compression negotiation.
#include "network_drivers/presentation/ssh/transport/zlib/zlib.h" // Uses ssh_deflate_bound.
#endif
#ifdef PROTOCORE_SSH_KEX_BENCH
// The one owned KEX-bench context (see transport.h). Set by ssh_kex_generate / ssh_kexdh_handle; the
// rig firmware prints it. Single active connection during a bench run. Thus a plain instance suffices.
SshKexBenchCtx protocore_ssh_kex_bench = {0, 0, 0};
#endif

SshSession ssh_sess[MAX_SSH_CONNS];
// ---------------------------------------------------------------------------
// Negotiable algorithms. The server supports two KEX methods and two host-key types. The cipher, the MAC and the
// compression do not change.
//
// The negotiation does not depend on the crypto. It moves toward the suite that ssh_kex_set_prefer_rsa() selects
// (default: RSA/DH, hardware-accelerated on ESP32). It still advertises both suites. Thus a client that supports only
// one still connects.
// ---------------------------------------------------------------------------

// Arrays, and not pointers, because the KEXINIT worst case below sums EMBED_SIZEOF() over these.
// The X25519 shared secret of a low-order point: 32 zero octets (RFC 7748 sec 6.1).

static const char KEX_DH[] = "diffie-hellman-group14-sha256";
static const char KEX_C25519[] = "curve25519-sha256";
static const char KEX_C25519_LIBSSH[] = "curve25519-sha256@libssh.org"; // identical wire protocol
static const char KEX_ECDH_NISTP256[] = "ecdh-sha2-nistp256";           // NIST P-256 ECDH (RFC 5656 §4)
#if PROTOCORE_ENABLE_PQC_KEX
static const char KEX_MLKEM768[] = "mlkem768x25519-sha256"; // PQ/T hybrid (ML-KEM-768 + X25519)
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
static const char KEX_SNTRUP761[] = "sntrup761x25519-sha512@openssh.com"; // PQ/T hybrid (NTRU Prime + X25519)
#endif
// The bytes of the largest S_REPLY of the build: the ciphertext of the hybrid, then Q_S. The ciphertext of ML-KEM-768
// is the larger of the two. A build with no hybrid has no S_REPLY.
#if PROTOCORE_ENABLE_PQC_KEX
#define SSH_S_REPLY_MAX (IDEMIP_ML_KEM_CIPHER_LEN + 32)
#elif PROTOCORE_ENABLE_SSH_SNTRUP761
#define SSH_S_REPLY_MAX (IDEMIP_SNTRUP761_CIPHER_LEN + 32)
#else
#define SSH_S_REPLY_MAX 0
#endif
static const char HOSTKEY_RSA_SHA256[] = "rsa-sha2-256";
static const char HOSTKEY_RSA_SHA512[] = "rsa-sha2-512";
static const char HOSTKEY_ED[] = "ssh-ed25519";
static const char HOSTKEY_ECDSA[] = "ecdsa-sha2-nistp256";
static const char ALG_CIPHER[] = "aes256-ctr";
static const char ALG_CIPHER_GCM[] = "aes256-gcm@openssh.com";
// Advertised cipher preference (OpenSSH's default order): chacha20-poly1305@openssh.com (AEAD)
// first, aes256-gcm@openssh.com (AEAD, HW-accelerated) second, aes256-ctr (HW fallback) last.
static const char ALG_CIPHER_LIST[] = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr";
static const char ALG_MAC[] = "hmac-sha2-256";
// Advertised MAC preference (aes256-ctr only; the chacha AEAD needs none): encrypt-then-MAC first
// (OpenSSH's default), then plain encrypt-and-MAC.
static const char ALG_MAC_LIST[] = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
                                   "hmac-sha2-256,hmac-sha2-512";
static const char ALG_COMP[] = "none";
#if PROTOCORE_ENABLE_SSH_ZLIB
// Compression preference (both directions): zlib@openssh.com (delayed, OpenSSH's default) first, then
// zlib (immediate), then none. s2c deflates (ssh_zlib); c2s inflates OpenSSH's Z_PARTIAL_FLUSH stream
// (ssh_inflate). Advertised for c2s and s2c alike.
static const char ALG_COMP_ZLIB[] = "zlib@openssh.com,zlib,none";
#else
static const char ALG_COMP_ZLIB[] = "none";
#endif
// RFC 8308 indicator a client sets in its kex_algorithms to request EXT_INFO.
// ---------------------------------------------------------------------------
// KEXINIT worst case (RFC 4253 sec 7.1), summed from the names above.
// ---------------------------------------------------------------------------

// One name in a comma-separated list: its text plus the separator that may precede it.
#define SSH_ADV(name) (EMBED_SIZEOF(name)) // EMBED_SIZEOF includes the NUL, which pays for the comma

// kex_algorithms: every method this build advertises, plus the indicators of the role.
#if PROTOCORE_ENABLE_PQC_KEX
#define SSH_ADV_MLKEM SSH_ADV(KEX_MLKEM768)
#else
#define SSH_ADV_MLKEM 0u
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
#define SSH_ADV_SNTRUP SSH_ADV(KEX_SNTRUP761)
#else
#define SSH_ADV_SNTRUP 0u
#endif
#define SSH_KEXLIST_MAX                                                                                                \
    (SSH_ADV_MLKEM + SSH_ADV_SNTRUP + SSH_ADV(KEX_DH) + SSH_ADV(KEX_ECDH_NISTP256) + SSH_ADV(KEX_C25519) +             \
     SSH_ADV(KEX_C25519_LIBSSH) + PROTOCORE_SSH_INDICATORS_MAX)

// server_host_key_algorithms: all four, for a build that holds all key types.
#define SSH_HKLIST_MAX                                                                                                 \
    (SSH_ADV(HOSTKEY_RSA_SHA512) + SSH_ADV(HOSTKEY_RSA_SHA256) + SSH_ADV(HOSTKEY_ECDSA) + SSH_ADV(HOSTKEY_ED))

// The payload: msg + cookie + ten name-lists each with its uint32 + the guess flag + the reserved uint32.
#define SSH_KEXINIT_S_WORST                                                                                            \
    (1u + 16u + (4u + SSH_KEXLIST_MAX) + (4u + SSH_HKLIST_MAX) + (2u * (4u + EMBED_SIZEOF(ALG_CIPHER_LIST))) +         \
     (2u * (4u + EMBED_SIZEOF(ALG_MAC_LIST))) + (2u * (4u + EMBED_SIZEOF(ALG_COMP_ZLIB))) + (2u * 4u) + 1u + 4u)

EMBED_STATIC_ASSERT(PROTOCORE_SSH_KEXINIT_S_MAX >= SSH_KEXINIT_S_WORST,
                    "PROTOCORE_SSH_KEXINIT_S_MAX must cover every name this build advertises: raise it in transport.h");

EMBED_STATIC_ASSERT(SSH_PKT_BUF_SIZE >= SSH_KEXINIT_S_WORST,
                    "the reply buffer must hold our own KEXINIT: raise SSH_PKT_BUF_SIZE");

// The code joins the two lists in these before they get to the payload. Thus each holds its own worst case.
#define SSH_KEXLIST_BUF 224
#define SSH_HKLIST_BUF 64
EMBED_STATIC_ASSERT(SSH_KEXLIST_BUF >= SSH_KEXLIST_MAX,
                    "kexlist[] drops an advertised KEX name: raise SSH_KEXLIST_BUF");
EMBED_STATIC_ASSERT(SSH_HKLIST_BUF >= SSH_HKLIST_MAX,
                    "hklist[] drops an advertised host-key name: raise SSH_HKLIST_BUF");

// All SSH transport host-key/KEX state, which one instance owns (internal linkage). It has the runtime KEX preference
// (true = prefer the hardware-accelerated RSA/DH suite). It has the optional ssh-ed25519 host key, and ssh_rsa loads
// the RSA host key. One named owner, which other translation units cannot get to.
struct SshTransportStorage
{
    embed_u8 ed_seed[32];                              ///< ssh-ed25519 host signing seed.
    embed_u8 ed_pub[32];                               ///< its raw public key.
    embed_bool ed_have;                                ///< that key is in use.
    embed_u8 ecdsa_priv[IDEMIP_ECDSA_P256_SECRET_LEN]; ///< P-256 host private scalar d.
    embed_u8 ecdsa_pub[IDEMIP_ECDSA_P256_PUBLIC_LEN];  ///< P-256 host public point (0x04||X||Y).
    embed_bool ecdsa_have;                             ///< that key is in use.
    embed_bool prefer_rsa; ///< the runtime KEX preference: prefer the accelerated RSA/DH suite.
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_TRANSPORT_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    SSH_TRANSPORT_OFF_CTX + EMBED_SIZEOF(struct SshTransportStorage) <= PROTOCORE_SSH_TRANSPORT_BORROW,
    "PROTOCORE_SSH_TRANSPORT_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SSH_TRANSPORT_CTX(w)                                                                                           \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SshTransportStorage *)(const void *)((w) + SSH_TRANSPORT_OFF_CTX),             \
        default: (struct SshTransportStorage *)(void *)((w) + SSH_TRANSPORT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_SSH_TRANSPORT_BORROW persistent bytes
} SshTransportOwnCtx;
static SshTransportOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_transport_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_TRANSPORT_BORROW));
LocusCarcerum(ssh_transport_span_site, MMGR_MAXIMUM_SECURITY(ssh_transport_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_transport_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span = (embed_u8 *)protocore_secure_persist_from(&ssh_transport_span_site.ssh_transport_span_cells,
                                                               PROTOCORE_SSH_TRANSPORT_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        SSH_TRANSPORT_CTX(s_own.span)->prefer_rsa = EMBED_TRUE;
    }
    return s_own.span;
}

void ssh_kex_set_prefer_rsa(embed_bool prefer)
{
    SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa = prefer;
}
embed_bool ssh_kex_prefer_rsa(void)
{
    return SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa;
}

EMBED_STATIC_ASSERT(IDEMIP_DH_GROUP14_WORK_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of group 14: raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(IDEMIP_RSA_VERIFY_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of an RSA check: raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(IDEMIP_ECDSA_P256_WORK_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of ECDSA: raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(IDEMIP_ECDH_P256_WORK_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of ECDH: raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(IDEMIP_ED25519_WORK_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of Ed25519: raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(IDEMIP_X25519_WORK_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of X25519: raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(IDEMIP_ML_KEM_WORK_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of ML-KEM: raise it in feature_en_error.h");
EMBED_STATIC_ASSERT(IDEMIP_SNTRUP761_WORK_BYTES <= PROTOCORE_SECURE_WORK_SSH_KEY,
                    "PROTOCORE_SECURE_WORK_SSH_KEY is short of sntrup761: raise it in feature_en_error.h");
// A build can pin the size of the pool. A pin with no room for one operation leaves the server with no host key.
EMBED_STATIC_ASSERT(
    PROTOCORE_SECURE_ARENA_SIZE >=
        PROTOCORE_SECURE_WORK_SSH_KEY + PROTOCORE_SECURE_WORK_SSHCONN + PROTOCORE_SECURE_WORK_WIFI,
    "PROTOCORE_SECURE_ARENA_SIZE has no room for one key operation of SSH: raise the pin or take it out");

embed_u8 *protocore_ssh_work_take(embed_word size)
{
    return (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(size, protocore_secure_owner());
}
void protocore_ssh_work_end(embed_u8 *work)
{
    protocore_secure_guard()->buf_release(work, protocore_secure_owner());
}

// The check of a signature, one for each kind of key. A full secure pool gives EMBED_FALSE, as a signature that does
// not hold does.
static embed_bool ssh_ed25519_holds(const embed_u8 *key, const embed_u8 *text, embed_word len, const embed_u8 *sig)
{
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ED25519_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool holds = ed25519.verify(cell, key, text, len, sig);
    protocore_ssh_work_end(cell);
    return holds;
}
static embed_bool ssh_ecdsa_holds(const embed_u8 *key, const embed_u8 *text, embed_word len, const embed_u8 *sig)
{
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ECDSA_P256_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool holds = ecdsa_p256.verify(cell, key, text, len, sig);
    protocore_ssh_work_end(cell);
    return holds;
}
// The modulus @p n has PROTOCORE_RSA_KEY_BYTES octets and the exponent @p e has 4, as parse_rsa_pubkey writes them.
static embed_bool ssh_rsa_holds(const embed_u8 *n, const embed_u8 *e, const RsaMessage *message, const embed_u8 *sig,
                                embed_word sig_len)
{
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_RSA_VERIFY_BYTES);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const RsaKey key = {.modulus = n, .modulus_len = PROTOCORE_RSA_KEY_BYTES, .exponent = e, .exponent_len = 4u};
    const embed_bool holds = rsa.pkcs1_verify(cell, &key, message, sig, sig_len);
    protocore_ssh_work_end(cell);
    return holds;
}

// One X25519 of a key exchange. A peer point of low order gives EMBED_FALSE (RFC 7748 sec 6.1), and a full pool too.
static embed_bool ssh_x25519_shared(const embed_u8 *scalar, const embed_u8 *point, embed_u8 *out)
{
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_X25519_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool good = x25519.shared(cell, scalar, point, out);
    protocore_ssh_work_end(cell);
    return good;
}

// K = e^y mod p of group 14, for a peer value of @p peer_len octets. A value outside 1 < e < p-1 gives EMBED_FALSE
// (RFC 8268 sec 4).
static embed_bool ssh_group14_shared(const embed_u8 *secret, embed_word secret_len, const embed_u8 *peer,
                                     embed_word peer_len, embed_u8 out[IDEMIP_DH_GROUP14_LEN])
{
    if (peer_len > IDEMIP_DH_GROUP14_LEN)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_DH_GROUP14_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    // The number goes to the end of a field of the full length, and @p out is that field.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = IDEMIP_DH_GROUP14_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + (IDEMIP_DH_GROUP14_LEN - peer_len), .src = peer, .bytes = peer_len);
    const embed_bool good = dh_group14.shared(cell, secret, secret_len, out, out);
    protocore_ssh_work_end(cell);
    if (!good)
    {
        mmgr_buf_zero(out, IDEMIP_DH_GROUP14_LEN);
    }
    return good;
}

#if PROTOCORE_ENABLE_PQC_KEX
// K = SHA256(K_PQ || K_CL) of mlkem768x25519-sha256. The call zeroes both secrets.
static embed_bool ssh_mlkem_join(embed_u8 k_pq[32], embed_u8 k_cl[32], embed_u8 *k_out)
{
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_SHA256_STREAM_BYTES);
    if (cell != EMBED_NULL)
    {
        sha256.begin(cell);
        sha256.take(cell, k_pq, 32u);
        sha256.take(cell, k_cl, 32u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = k_out, .src = sha256.finish(cell), .bytes = IDEMIP_SHA256_LEN);
        protocore_ssh_work_end(cell);
    }
    mmgr_buf_zero(k_pq, 32u);
    mmgr_buf_zero(k_cl, 32u);
    return (embed_bool)(cell != EMBED_NULL);
}
#endif

#if PROTOCORE_ENABLE_SSH_SNTRUP761
// K = SHA512(K_PQ || K_CL) of sntrup761x25519-sha512. The call zeroes both secrets.
static embed_bool ssh_sntrup_join(embed_u8 k_pq[32], embed_u8 k_cl[32], embed_u8 *k_out)
{
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_SHA512_WORK_BYTES);
    if (cell != EMBED_NULL)
    {
        sha512.begin(cell);
        sha512.take(cell, k_pq, 32u);
        sha512.take(cell, k_cl, 32u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = k_out, .src = sha512.finish(cell), .bytes = IDEMIP_SHA512_LEN);
        protocore_ssh_work_end(cell);
    }
    mmgr_buf_zero(k_pq, 32u);
    mmgr_buf_zero(k_cl, 32u);
    return (embed_bool)(cell != EMBED_NULL);
}
#endif

embed_bool protocore_ssh_hostkey_ed25519_set(const embed_u8 seed[32])
{
    // The public key derives in a cell of its own. The bytes of a connection can hold the state of a packet.
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ED25519_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_seed, .src = seed,
               .bytes = 32);
    ed25519.public_key(cell, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_seed,
                       SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_pub);
    protocore_ssh_work_end(cell);
    SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_have = EMBED_TRUE;
    return EMBED_TRUE;
}
embed_bool protocore_ssh_hostkey_ed25519_available(void)
{
    return SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_have;
}
embed_bool protocore_ssh_hostkey_ecdsa_set(const embed_u8 priv[IDEMIP_ECDSA_P256_SECRET_LEN])
{
    // Derive and cache the public point; reject an invalid scalar (leaves ecdsa_have false).
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ECDSA_P256_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_bool ecdsa_ok =
        ecdsa_p256.public_key(cell, priv, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_pub);
    protocore_ssh_work_end(cell);
    if (!ecdsa_ok)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_priv, .src = priv,
               .bytes = IDEMIP_ECDSA_P256_SECRET_LEN);
    SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_have = EMBED_TRUE;
    return EMBED_TRUE;
}
embed_bool protocore_ssh_hostkey_ecdsa_available(void)
{
    return SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_have;
}
static embed_bool hostkey_rsa_available(void)
{
    return ssh_host_pubkey.loaded;
}

// Build the KEX / host-key advertise lists in preference order (RFC 4253 §7.1 name-
// lists). A server lists the host-key types it holds, a client the ones it accepts.
// The kex_algorithms list carries this role's RFC 8308 sec 2.2 indicator as its last name.
// server-sig-algs (RFC 8308) uses the same host-key ordering. Written into a caller buffer.
static void build_kex_list(char *out, embed_word cap, embed_bool as_client)
{
    // The indicators are the last names of the list. Thus they carry the separator that precedes them.
    char ext_info[PROTOCORE_SSH_INDICATORS_MAX];
    ext_info[0] = ',';
    const char *extension_text = Extension.indicators(protocore_ssh_transport_span(), as_client);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = ext_info + 1, .src = extension_text,
               .cap = EMBED_SIZEOF(ext_info) - 1);
    embed_word n = 0;
    // Post-quantum hybrids advertised first: a PQC-capable peer (OpenSSH 9.9+, which also lists them first) negotiates
    // one over classical X25519, closing the harvest-now-decrypt-later gap. Each has its own gate. Thus a build with a
    // small footprint can offer only ML-KEM. The buffer kexlist[] holds the full list of both hybrids, with margin,
    // and thus the appends never truncate.
#if PROTOCORE_ENABLE_PQC_KEX
    char *const sb_mlkem_out = out + n;
    const embed_word sb_mlkem_cap = cap - n;
    embed_word sb_mlkem = 0;
    sb_mlkem = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_mlkem_out, .cap = sb_mlkem_cap, .at = sb_mlkem,
                          .text = KEX_MLKEM768);
    sb_mlkem = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = sb_mlkem_out, .cap = sb_mlkem_cap, .at = sb_mlkem,
                          .text = ",", .text_len = EMBED_SIZEOF(",") - 1u);
    n += EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_mlkem_out, .cap = sb_mlkem_cap, .at = sb_mlkem);
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    char *const sb_sntrup_out = out + n;
    const embed_word sb_sntrup_cap = cap - n;
    embed_word sb_sntrup = 0;
    sb_sntrup = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_sntrup_out, .cap = sb_sntrup_cap,
                           .at = sb_sntrup, .text = KEX_SNTRUP761);
    sb_sntrup = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = sb_sntrup_out, .cap = sb_sntrup_cap,
                           .at = sb_sntrup, .text = ",", .text_len = EMBED_SIZEOF(",") - 1u);
    n += EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_sntrup_out, .cap = sb_sntrup_cap, .at = sb_sntrup);
#endif
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
    // The list holds the hybrids and the indicator. Each hybrid above ends with its comma. Thus the indicator goes in
    // with no comma of its own.
    char *const sb_ext_out = out + n;
    const embed_word sb_ext_cap = cap - n;
    const embed_word sb_ext = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_ext_out, .cap = sb_ext_cap,
                                         .at = 0u, .text = ext_info + 1);
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_ext_out, .cap = sb_ext_cap, .at = sb_ext);
#else
    const char *c1 = KEX_C25519;
    const char *c2 = KEX_C25519_LIBSSH;
    const char *dh = KEX_DH;
    const char *ec = KEX_ECDH_NISTP256; // NIST P-256 ECDH (RFC 5656)
    if (SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa)
    {
        char *const sb157_out = out + n;
        const embed_word sb157_cap = cap - n;
        embed_word sb157 = 0;
        sb157 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157, .text = dh);
        sb157 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157, .text = ",");
        sb157 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157, .text = ec);
        sb157 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157, .text = ",");
        sb157 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157, .text = c1);
        sb157 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157, .text = ",");
        sb157 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157, .text = c2);
        sb157 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157,
                           .text = ext_info);
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157);
    }
    else
    {
        char *const sb159_out = out + n;
        const embed_word sb159_cap = cap - n;
        embed_word sb159 = 0;
        sb159 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159, .text = c1);
        sb159 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159, .text = ",");
        sb159 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159, .text = c2);
        sb159 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159, .text = ",");
        sb159 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159, .text = ec);
        sb159 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159, .text = ",");
        sb159 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159, .text = dh);
        sb159 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159,
                           .text = ext_info);
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159);
    }
#endif
}
static void build_hostkey_list(char *out, embed_word cap, embed_bool as_client)
{
    // The one "ssh-rsa" host key is behind both rsa-sha2-512 and rsa-sha2-256 (RFC 8332). Advertise 512 before 256, in
    // the order of OpenSSH. A server lists the keys it holds, a client every algorithm verify_host_sig accepts.
    embed_bool rsa = hostkey_rsa_available();
    embed_bool ed = protocore_ssh_hostkey_ed25519_available();
    embed_bool ec = protocore_ssh_hostkey_ecdsa_available();
    if (as_client)
    {
        rsa = EMBED_TRUE;
        ed = EMBED_TRUE;
        ec = EMBED_TRUE;
    }
    // A host key we can offer: the wire name and whether the key is on the device.
    typedef struct
    {
        const char *name;
        embed_bool ok;
    } HostkeyCand;
    HostkeyCand cand[4] = {{0, EMBED_FALSE}, {0, EMBED_FALSE}, {0, EMBED_FALSE}, {0, EMBED_FALSE}};
    if (SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa)
    {
        cand[0] = (HostkeyCand){HOSTKEY_RSA_SHA512, rsa};
        cand[1] = (HostkeyCand){HOSTKEY_RSA_SHA256, rsa};
        cand[2] = (HostkeyCand){HOSTKEY_ECDSA, ec};
        cand[3] = (HostkeyCand){HOSTKEY_ED, ed};
    }
    else
    {
        cand[0] = (HostkeyCand){HOSTKEY_ED, ed};
        cand[1] = (HostkeyCand){HOSTKEY_ECDSA, ec};
        cand[2] = (HostkeyCand){HOSTKEY_RSA_SHA512, rsa};
        cand[3] = (HostkeyCand){HOSTKEY_RSA_SHA256, rsa};
    }
    out[0] = '\0';
    for (int k = 0; k < 4; k++)
    {
        if (!cand[k].ok)
        {
            continue;
        }
        embed_word l = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = out, .cap = cap);
        char *const sb194_out = out + l;
        const embed_word sb194_cap = cap - l;
        embed_word sb194 = 0;
        sb194 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb194_out, .cap = sb194_cap, .at = sb194,
                           .text = l ? "," : "");
        sb194 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb194_out, .cap = sb194_cap, .at = sb194,
                           .text = cand[k].name);
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb194_out, .cap = sb194_cap, .at = sb194);
    }
}

// A name that an exchange can select, and the algorithm that it selects. One type serves each list of RFC 4253 sec 7.1.
typedef struct
{
    const char *name;
    embed_u8 tag;
} AlgCand;

// The candidates of one list, in the preference order of this end.
typedef struct
{
    const AlgCand *at;
    embed_u8 count;
} AlgList;

#define ALG_LIST(table_) ((AlgList){(table_), (embed_u8)(EMBED_SIZEOF(table_) / EMBED_SIZEOF((table_)[0]))})

// The kex_algorithms and the server_host_key_algorithms, each in its two orders. The hybrids are first in both.
static const AlgCand KEX_CANDS[] = {
#if PROTOCORE_ENABLE_PQC_KEX
    {KEX_MLKEM768, SSH_KEX_MLKEM768_X25519},
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    {KEX_SNTRUP761, SSH_KEX_SNTRUP761_X25519},
#endif
#if !PROTOCORE_SSH_KEX_HYBRID_ONLY
    {KEX_C25519, SSH_KEX_CURVE25519},           {KEX_C25519_LIBSSH, SSH_KEX_CURVE25519},
    {KEX_ECDH_NISTP256, SSH_KEX_ECDH_NISTP256}, {KEX_DH, SSH_KEX_DH_GROUP14},
#endif
};
static const AlgCand KEX_CANDS_RSA[] = {
#if PROTOCORE_ENABLE_PQC_KEX
    {KEX_MLKEM768, SSH_KEX_MLKEM768_X25519},
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    {KEX_SNTRUP761, SSH_KEX_SNTRUP761_X25519},
#endif
#if !PROTOCORE_SSH_KEX_HYBRID_ONLY
    {KEX_DH, SSH_KEX_DH_GROUP14},
    {KEX_ECDH_NISTP256, SSH_KEX_ECDH_NISTP256},
    {KEX_C25519, SSH_KEX_CURVE25519},
    {KEX_C25519_LIBSSH, SSH_KEX_CURVE25519},
#endif
};
static const AlgCand HOSTKEY_CANDS[] = {{HOSTKEY_ED, SSH_HOSTKEY_ED25519},
                                        {HOSTKEY_ECDSA, SSH_HOSTKEY_ECDSA_NISTP256},
                                        {HOSTKEY_RSA_SHA512, SSH_HOSTKEY_RSA_SHA512},
                                        {HOSTKEY_RSA_SHA256, SSH_HOSTKEY_RSA_SHA256}};
static const AlgCand HOSTKEY_CANDS_RSA[] = {{HOSTKEY_RSA_SHA512, SSH_HOSTKEY_RSA_SHA512},
                                            {HOSTKEY_RSA_SHA256, SSH_HOSTKEY_RSA_SHA256},
                                            {HOSTKEY_ECDSA, SSH_HOSTKEY_ECDSA_NISTP256},
                                            {HOSTKEY_ED, SSH_HOSTKEY_ED25519}};
static const AlgCand CIPHER_CANDS[] = {{"chacha20-poly1305@openssh.com", SSH_CIPHER_CHACHA20POLY1305},
                                       {ALG_CIPHER_GCM, SSH_CIPHER_AES256GCM},
                                       {ALG_CIPHER, SSH_CIPHER_AES256CTR}};
// The encrypt-then-MAC variants are first, as in OpenSSH.
static const AlgCand MAC_CANDS[] = {{"hmac-sha2-256-etm@openssh.com", SSH_MAC_HMAC_SHA256_ETM},
                                    {"hmac-sha2-512-etm@openssh.com", SSH_MAC_HMAC_SHA512_ETM},
                                    {ALG_MAC, SSH_MAC_HMAC_SHA256},
                                    {"hmac-sha2-512", SSH_MAC_HMAC_SHA512}};
#if PROTOCORE_ENABLE_SSH_ZLIB
static const AlgCand COMP_CANDS[] = {
    {"zlib@openssh.com", SSH_COMP_ZLIB_DELAYED}, {"zlib", SSH_COMP_ZLIB}, {ALG_COMP, SSH_COMP_NONE}};
#else
static const AlgCand COMP_CANDS[] = {{ALG_COMP, 0u}};
#endif

// The name-lists of a KEXINIT, by their number (RFC 4253 sec 7.1).
#define KEXINIT_FIELD_KEX 1u
#define KEXINIT_FIELD_HOSTKEY 2u
#define KEXINIT_FIELD_CIPHER_C2S 3u
#define KEXINIT_FIELD_CIPHER_S2C 4u
#define KEXINIT_FIELD_MAC_C2S 5u
#define KEXINIT_FIELD_MAC_S2C 6u
#define KEXINIT_FIELD_COMP_C2S 7u
#define KEXINIT_FIELD_COMP_S2C 8u
#define KEXINIT_FIELD_REST 11u
#define KEXINIT_FIELD_DONE 12u
// The octets of the first field, the message number and the cookie, and of the last one: the flag and a uint32.
#define KEXINIT_HEAD_LEN 17u
#define KEXINIT_REST_LEN 5u
#define KEXINIT_NO_PICK 0xFFu

// The candidates of name-list @p field.
static AlgList kexinit_candidates(embed_u8 field)
{
    const embed_bool prefer_rsa = SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa;
    switch (field)
    {
    case KEXINIT_FIELD_KEX:
        return prefer_rsa ? ALG_LIST(KEX_CANDS_RSA) : ALG_LIST(KEX_CANDS);
    case KEXINIT_FIELD_HOSTKEY:
        return prefer_rsa ? ALG_LIST(HOSTKEY_CANDS_RSA) : ALG_LIST(HOSTKEY_CANDS);
    case KEXINIT_FIELD_CIPHER_C2S:
    case KEXINIT_FIELD_CIPHER_S2C:
        return ALG_LIST(CIPHER_CANDS);
    case KEXINIT_FIELD_MAC_C2S:
    case KEXINIT_FIELD_MAC_S2C:
        return ALG_LIST(MAC_CANDS);
    default:
        return ALG_LIST(COMP_CANDS);
    }
}

// True when this end can use the host key algorithm @p tag. A server needs the key. A client checks each kind.
static embed_bool hostkey_usable(embed_u8 tag, embed_bool as_client)
{
    if (as_client)
    {
        return EMBED_TRUE;
    }
    switch (tag)
    {
    case SSH_HOSTKEY_ED25519:
        return protocore_ssh_hostkey_ed25519_available();
    case SSH_HOSTKEY_ECDSA_NISTP256:
        return protocore_ssh_hostkey_ecdsa_available();
    default:
        return hostkey_rsa_available();
    }
}

// True when the name of the reader is @p want.
static embed_bool kexinit_name_is(const SshKexinitRead *r, const char *want)
{
    const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = PROTOCORE_SSH_NAME_MAX + 1u);
    return (embed_bool)(len == r->name_len &&
                        EMBED_CALL(memor.cmp, MemoriaCfg, .src = r->name, .other = want, .bytes = len) == 0);
}

// Take the name that is complete. RFC 4253 sec 7.1: the algorithm is the first name of the list of the CLIENT that the
// server also has. Thus a server takes the first match. A client takes the match that is first in its own list.
static void kexinit_name_take(SshKexinitRead *r, embed_bool as_client)
{
    if (r->field == KEXINIT_FIELD_KEX)
    {
        // Each end lists the indicators of its own role
        const embed_u8 *const work = protocore_ssh_transport_span();
        r->ext_info |= kexinit_name_is(r, Extension.info_indicator(work, !as_client));
        r->strict |= kexinit_name_is(r, Extension.strict_indicator(work, !as_client));
    }
    const AlgList list = kexinit_candidates(r->field);
    const embed_u8 at = r->field - 1u;
    embed_u8 rank = 0u; // the place of the candidate in the list that this end sends
    embed_bool found = EMBED_FALSE;
    for (embed_u8 c = 0u; c < list.count && !found; c++)
    {
        if (r->field == KEXINIT_FIELD_HOSTKEY && !hostkey_usable(list.at[c].tag, as_client))
        {
            continue;
        }
        found = kexinit_name_is(r, list.at[c].name);
        if (found && (r->pick[at] == KEXINIT_NO_PICK || (as_client && rank < r->pick[at])))
        {
            r->pick[at] = rank;
            r->tag[at] = list.at[c].tag;
        }
        rank++;
    }
    // RFC 4253 sec 7.1: the guess of an end is the first name of its first two lists
    if (r->first && r->field <= KEXINIT_FIELD_HOSTKEY && (!found || rank != 1u))
    {
        r->other_guess = EMBED_TRUE;
    }
}

// The field is complete. The next one starts.
static void kexinit_field_next(SshKexinitRead *r)
{
    r->field++;
    r->length_octets = 0u;
    r->name_len = 0u;
    r->first = EMBED_TRUE;
    r->left = r->field == KEXINIT_FIELD_REST ? KEXINIT_REST_LEN : 0u;
}

// Take octets of the name-list from the @p len octets at @p data. Returns the count that it took.
static embed_word kexinit_list_take(SshKexinitRead *r, const embed_u8 *data, embed_word len, embed_bool as_client)
{
    if (r->length_octets < 4u)
    {
        r->left = (r->left << 8) | data[0];
        r->length_octets++;
        if (r->length_octets == 4u && r->left == 0u)
        {
            r->other_guess |= r->field <= KEXINIT_FIELD_HOSTKEY; // a list with no name has no guess
            kexinit_field_next(r);
        }
        return 1u;
    }
    const embed_word part = len < r->left ? len : r->left;
    // Explicit cast reads the names as text
    const embed_word run =
        EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = (const char *)data, .cap = part, .other = ",");
    const embed_bool ends = (embed_bool)(run < part && data[run] == ',');
    const embed_word octets = (run < part && !ends) ? run + 1u : run; // an octet of zero is part of the name
    const embed_word room =
        PROTOCORE_SSH_NAME_MAX - (r->name_len < PROTOCORE_SSH_NAME_MAX ? r->name_len : PROTOCORE_SSH_NAME_MAX);
    if (octets <= room)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r->name + r->name_len, .src = data, .bytes = octets);
        r->name_len =
            (embed_u8)(r->name_len + octets); // Explicit cast narrows a length of PROTOCORE_SSH_NAME_MAX or less
    }
    else
    {
        r->name_len = PROTOCORE_SSH_NAME_MAX + 1u;
    }
    const embed_word took = octets + (ends ? 1u : 0u);
    r->left -= (embed_u32)took; // Explicit cast narrows a count that left bounds
    if (ends || r->left == 0u)
    {
        if (r->field <= KEXINIT_FIELD_COMP_S2C)
        {
            kexinit_name_take(r, as_client);
        }
        r->name_len = 0u;
        r->first = EMBED_FALSE;
    }
    if (r->left == 0u)
    {
        kexinit_field_next(r);
    }
    return took;
}

// Read the next @p len octets of the KEXINIT.
static void kexinit_read(SshKexinitRead *r, const embed_u8 *data, embed_word len, embed_bool as_client)
{
    while (len > 0u && r->field != KEXINIT_FIELD_DONE)
    {
        embed_word took = 0u;
        if (r->field == 0u || r->field == KEXINIT_FIELD_REST)
        {
            if (r->field == KEXINIT_FIELD_REST && r->left == KEXINIT_REST_LEN)
            {
                r->follows = (embed_bool)(data[0] != 0u);
            }
            took = len < r->left ? len : r->left;
            r->left -= (embed_u32)took; // Explicit cast narrows a count that left bounds
            if (r->left == 0u)
            {
                kexinit_field_next(r);
            }
        }
        else
        {
            took = kexinit_list_take(r, data, len, as_client);
        }
        data += took;
        len -= took;
    }
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

void ssh_transport_init(embed_u8 i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    // The cellblock of a connection holds exactly its span. Thus an index in the pool always has one.
    embed_u8 *const base = Ssh.conn_slot(protocore_ssh_span(), i);

    // The session's buffers, at their offsets in the connection's storage.
    SshSession *s = &ssh_sess[i];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = EMBED_SIZEOF(*s));
    s->v_c = (char *)(base + SSH_OFF_V_C);
    s->v_s = (char *)(base + SSH_OFF_V_S);
    s->ident_buf = base + SSH_OFF_IDENT;
    s->own_kexinit = base + PROTOCORE_SSH_OFF_OWN_KEXINIT;
    s->kex_hash = base + PROTOCORE_SSH_OFF_KEX_HASH;
    s->cpub = base + SSH_OFF_CPUB;
    s->session_id = base + SSH_OFF_SESSION_ID;
    s->ecdh_sk = base + SSH_OFF_ECDH_SK;
    s->ecdh_pk = base + SSH_OFF_ECDH_PK;
    PhaseMachineV.reset_args.i = i;
    PhaseMachine.reset(protocore_ssh_transport_span());
    s->last_data_ms = Clock.ms - PROTOCORE_SSH_REKEY_QUIET_MS; // no data came yet

    // Both key epochs, one stride apart; epoch_in / epoch_out select which one a site reads.
    for (embed_u8 e = 0; e < 2u; e++)
    {
        SshKeyMat *km = &ssh_keys[i][e];
        embed_u8 *k = base + SSH_OFF_EPOCH_0 + ((embed_word)e * SSH_EPOCH_STRIDE);
        km->chacha_key_c2s = k + SSH_OFF_CHACHA_C2S;
        km->chacha_key_s2c = k + SSH_OFF_CHACHA_S2C;
        km->mac_key_c2s = k + SSH_OFF_MAC_C2S;
        km->mac_key_s2c = k + SSH_OFF_MAC_S2C;
        km->aes_key_c2s = k + SSH_OFF_AES_KEY_C2S;
        km->aes_key_s2c = k + SSH_OFF_AES_KEY_S2C;
        km->aes_iv_c2s = k + SSH_OFF_AES_IV_C2S;
        km->aes_iv_s2c = k + SSH_OFF_AES_IV_S2C;
        km->active = EMBED_FALSE;
    }

    SshDhState *dh = &ssh_dh[i];
    dh->y = base + SSH_OFF_DH_Y;
    dh->f = base + SSH_OFF_DH_F;
}

// ---------------------------------------------------------------------------
// Identification string exchange (RFC 4253 §4.2)
// ---------------------------------------------------------------------------

void protocore_ssh_transport_send_ident(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshTransportV.slot;
    embed_u8 *out = SshTransportV.out_args.out;
    embed_word *out_len = &SshTransportV.out_args.out_len;
    const embed_word cap = SshTransportV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    SshSession *s = &ssh_sess[i];

    // Which string is ours, and which of the two H terms holds it.
    const char *ours = SSH_SERVER_VERSION;
    embed_word vlen = EMBED_SIZEOF(SSH_SERVER_VERSION) - 1;
    char *kept = s->v_s;
    embed_u16 *kept_len = &s->v_s_len;
    if (ssh_pkt[i].is_client)
    {
        ours = SSH_CLIENT_VERSION;
        vlen = EMBED_SIZEOF(SSH_CLIENT_VERSION) - 1;
        kept = s->v_c;
        kept_len = &s->v_c_len;
    }

    if (vlen + 2 > cap)
    {
        SshTransportV.i32 = -1;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = ours, .bytes = vlen);
    out[vlen] = '\r';
    out[vlen + 1] = '\n';
    *out_len = vlen + 2;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = kept, .src = ours, .bytes = vlen);
    kept[vlen] = '\0';
    *kept_len = (embed_u16)vlen;
    SshTransportV.i32 = 0;
    return;
}

// SSH-protoversion-softwareversion: the protoversion runs from past "SSH-" to the next '-'.
// RFC 4253 sec 4.2 fixes it at "2.0"; sec 5.1 makes a server's "1.99" identical to "2.0" here.
static embed_bool ident_protoversion_ok(const embed_u8 *line, embed_u16 n)
{
    embed_u16 p = 4;
    while (p < n && line[p] != '-')
    {
        p++;
    }
    if (p >= n)
    {
        return EMBED_FALSE; // no '-' closing the protoversion
    }
    const embed_u16 vlen = (embed_u16)(p - 4);
    return (vlen == 3 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = line + 4, .other = "2.0", .bytes = 3) == 0) ||
           (vlen == 4 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = line + 4, .other = "1.99", .bytes = 4) == 0);
}

void protocore_ssh_transport_recv_ident(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshTransportV.slot;
    const embed_u8 *data = SshTransportV.pkt.data;
    const embed_word len = SshTransportV.pkt.len;
    embed_word *consumed = &SshTransportV.pkt.consumed;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    SshSession *s = &ssh_sess[i];

    // The peer's string is the H term this role does not send.
    char *theirs = s->v_c;
    embed_u16 *theirs_len = &s->v_c_len;
    if (ssh_pkt[i].is_client)
    {
        theirs = s->v_s;
        theirs_len = &s->v_s_len;
    }

    embed_word k = 0;
    while (k < len)
    {
        embed_u8 c = data[k++];
        // RFC 4253 sec 4.2 forbids the null character in the identification string.
        if (c == '\0')
        {
            SshTransportV.i32 = -1;
            return;
        }
        if (c == '\n')
        {
            // End of a line. Strip a CR at its end, if there is one.
            embed_u16 n = s->ident_len;
            if (n > 0 && s->ident_buf[n - 1] == '\r')
            {
                n--;
            }

            const embed_bool ssh_line =
                n >= 4 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = s->ident_buf, .other = "SSH-", .bytes = 4) == 0;
            if (ssh_line && (n > SSH_VERSION_CONTENT_MAX || !ident_protoversion_ok(s->ident_buf, n)))
            {
                SshTransportV.i32 = -1;
                return;
            }
            if (ssh_line)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = theirs, .src = s->ident_buf, .bytes = n);
                theirs[n] = '\0';
                *theirs_len = n;
                s->ident_len = 0;
                PhaseMachineV.ident_done_args.i = i;
                PhaseMachine.ident_done(work);
                *consumed = k;
                SshTransportV.i32 = 1;
                return;
            }
            // RFC 4253 sec 4.2 lets the server send other lines before its identification string
            // and requires the client to process them. Thus only the client skips a non-SSH line.
            if (!ssh_pkt[i].is_client)
            {
                SshTransportV.i32 = -1;
                return;
            }
            s->ident_len = 0;
            continue;
        }

        if (s->ident_len >= SSH_VERSION_MAX)
        {
            SshTransportV.i32 = -1;
            return; // line too long
        }
        s->ident_buf[s->ident_len++] = c;
    }

    *consumed = k;
    SshTransportV.i32 = 0;
    return; // need more data
}

// ---------------------------------------------------------------------------
// KEXINIT (RFC 4253 §7.1)
// ---------------------------------------------------------------------------

void protocore_ssh_transport_kexinit_build(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshTransportV.slot;
    embed_u8 *payload = SshTransportV.out_args.out;
    embed_word *len = &SshTransportV.out_args.out_len;
    const embed_word cap = SshTransportV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    SshSession *s = &ssh_sess[i];
    const embed_bool as_client = ssh_pkt[i].is_client;

    // The digest of the exchange took this KEXINIT already, and it goes out now
    if (s->own_ready)
    {
        s->own_ready = EMBED_FALSE;
        *len = s->own_kexinit_len;
        SshTransportV.i32 = cap < *len ? -1 : 0;
        if (SshTransportV.i32 == 0)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload, .src = s->own_kexinit, .bytes = *len);
        }
        return;
    }

    // The exchange hash needs a copy of the payload: I_C as the client, and I_S as the server. The payload must fit the
    // output and the copy.
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = payload,
                             .cap = cap < PROTOCORE_SSH_KEXINIT_S_MAX ? cap : PROTOCORE_SSH_KEXINIT_S_MAX);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXINIT);

    embed_u8 cookie[16];
    RngV.fill_args.out = cookie;
    RngV.fill_args.len = EMBED_SIZEOF(cookie);
    Rng.fill(protocore_rng_span());
    EMBED_CALL(byteio.raw, OctetusCfg, .write_span = &w, .src = (const embed_u8 *)cookie,
               .bytes = EMBED_SIZEOF(cookie));

    char kexlist[SSH_KEXLIST_BUF];
    // All four host-key algs = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256" is 57 chars + NUL. A smaller
    // buffer drops rsa-sha2-256 with no message, when all three key types are in use.
    char hklist[SSH_HKLIST_BUF];
    build_kex_list(kexlist, EMBED_SIZEOF(kexlist), as_client);
    build_hostkey_list(hklist, EMBED_SIZEOF(hklist), as_client);
    // The ten name-lists of RFC 4253 sec 7.1, in order:
    // - `kex_algorithms`, in preference order, + ext-info-s.
    // - `server_host_key_algorithms`, only for the keys that this end holds.
    // - Encryption c2s and s2c: chacha20-poly1305 first, aes256-ctr as fallback.
    // - MAC c2s and s2c: only for aes256-ctr, and the AEAD cipher ignores it.
    // - Compression c2s and s2c: zlib@openssh.com / zlib in a zlib build, or none.
    // - Languages c2s and s2c: empty.
    protocore_ssh_wr_cstr(&w, kexlist);
    protocore_ssh_wr_cstr(&w, hklist);
    protocore_ssh_wr_cstr(&w, ALG_CIPHER_LIST);
    protocore_ssh_wr_cstr(&w, ALG_CIPHER_LIST);
    protocore_ssh_wr_cstr(&w, ALG_MAC_LIST);
    protocore_ssh_wr_cstr(&w, ALG_MAC_LIST);
    protocore_ssh_wr_cstr(&w, ALG_COMP_ZLIB);
    protocore_ssh_wr_cstr(&w, ALG_COMP_ZLIB);
    protocore_ssh_wr_cstr(&w, "");
    protocore_ssh_wr_cstr(&w, "");
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = 0);                 // first_kex_packet_follows = false
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = 0, .bytes = 4); // reserved

    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        SshTransportV.i32 = -1;
        return;
    }

    if (payload != s->own_kexinit)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->own_kexinit, .src = payload, .bytes = w.pos);
    }
    // Explicit cast narrows the length, which PROTOCORE_SSH_KEXINIT_S_MAX bounds
    s->own_kexinit_len = (embed_u16)w.pos;

    *len = w.pos;
    SshTransportV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// Exchange hash H (RFC 4253 §8) - streamed into the negotiated KEX hash (SHA-256 or SHA-512 via
// SshKexHash), no large buffer.
// ---------------------------------------------------------------------------

// Absorb @p len bytes of @p data into the digest running in @p work.
static void hash_bytes(embed_u8 *work, const embed_u8 *data, embed_word len)
{
    SshKexHashV.update_args.data = data;
    SshKexHashV.update_args.len = len;
    SshKexHash.update(work);
}

// Hash a 4-byte big-endian length prefix.
static void hash_u32(embed_u8 *work, embed_u32 v)
{
    embed_u8 b[4] = {(embed_u8)(v >> 24), (embed_u8)(v >> 16), (embed_u8)(v >> 8), (embed_u8)v};
    hash_bytes(work, b, 4);
}

// Hash an SSH string: uint32 length + raw bytes.
static void hash_string(embed_u8 *work, const embed_u8 *data, embed_word len)
{
    hash_u32(work, (embed_u32)len);
    hash_bytes(work, data, len);
}

// Hash an SSH mpint from a fixed-width big-endian integer. Strip the leading zero bytes. Add a 0x00 in front of a value
// whose top bit is 1, to keep it positive.
static void hash_mpint(embed_u8 *work, const embed_u8 *be, embed_word len)
{
    embed_word off = 0;
    while (off < len && be[off] == 0)
    {
        off++;
    }
    if (off == len)
    {
        // Value is zero → mpint is an empty string.
        hash_u32(work, 0);
        return;
    }
    embed_bool pad = (be[off] & 0x80u) != 0;
    embed_u32 mlen = (embed_u32)(len - off);
    if (pad)
    {
        mlen++;
    }
    hash_u32(work, mlen);
    if (pad)
    {
        embed_u8 zero = 0;
        hash_bytes(work, &zero, 1);
    }
    hash_bytes(work, be + off, len - off);
}

// The digest number @p k of the exchange of connection @p i.
static embed_u8 *kex_digest(embed_u8 i, embed_u32 k)
{
    return Ssh.conn_slot(protocore_ssh_span(), i) + PROTOCORE_SSH_OFF_KEX_HASH + (k * PROTOCORE_SSH_KEX_HASH_LEN);
}

// Start to read a KEXINIT of @p len octets from the peer. The digest of H takes V_C, V_S and the message (RFC 4253 sec
// 8), and no copy of the message stays. Thus it can have the 32768 octets of sec 6.1. I_C comes before I_S. Thus a
// client that did not send its own KEXINIT builds it first. A server gives its own one to the digest later.
static void kexinit_begin(embed_u8 i, embed_word len)
{
    SshSession *const s = &ssh_sess[i];
    const embed_bool as_client = ssh_pkt[i].is_client;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &s->kexinit, .val = 0, .bytes = EMBED_SIZEOF(s->kexinit));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s->kexinit.pick, .val = KEXINIT_NO_PICK,
               .bytes = PROTOCORE_SSH_KEXINIT_PICKS);
    s->kexinit.left = KEXINIT_HEAD_LEN;
    PhaseMachineV.kexinit_needs_reply_args.i = i;
    PhaseMachine.kexinit_needs_reply(protocore_ssh_transport_span());
    if (as_client && PhaseMachineV.ok && !s->own_ready)
    {
        SshTransportV.slot = i;
        SshTransportV.out_args.out = s->own_kexinit;
        SshTransportV.out_args.cap = PROTOCORE_SSH_KEXINIT_S_MAX;
        protocore_ssh_transport_kexinit_build(protocore_ssh_transport_span()); // an assert bounds its length
        s->own_ready = EMBED_TRUE;
    }
    for (embed_u32 k = 0u; k < PROTOCORE_SSH_KEX_HASHES; k++)
    {
        embed_u8 *const digest = kex_digest(i, k);
        SshKexHashV.init_args.is512 = (embed_bool)(k != 0u);
        SshKexHash.init(digest);
        hash_string(digest, (const embed_u8 *)s->v_c, s->v_c_len); // V_C
        hash_string(digest, (const embed_u8 *)s->v_s, s->v_s_len); // V_S
        if (as_client)
        {
            hash_string(digest, s->own_kexinit, s->own_kexinit_len); // I_C
        }
        hash_u32(digest, (embed_u32)len); // Explicit cast narrows a length that the packet bounds
    }
}

// The next @p len octets of the KEXINIT of the peer: I_C at a server, I_S at a client.
static void kexinit_take(embed_u8 i, const embed_u8 *data, embed_word len)
{
    for (embed_u32 k = 0u; k < PROTOCORE_SSH_KEX_HASHES; k++)
    {
        hash_bytes(kex_digest(i, k), data, len);
    }
    kexinit_read(&ssh_sess[i].kexinit, data, len, ssh_pkt[i].is_client);
}

// The KEXINIT of the peer is complete. Set the algorithms of the exchange. False when a field is not there, or when a
// list has no algorithm of this end (RFC 4253 sec 7.1).
static embed_bool kexinit_negotiate(embed_u8 i)
{
    SshSession *const s = &ssh_sess[i];
    const SshKexinitRead *const r = &s->kexinit;
    // RFC 8308 sec 2.2 lets a server send SSH_MSG_EXT_INFO after an 'ext-info-c', and a client after an 'ext-info-s'
    s->ext_info_enabled = r->ext_info;
    // Only the first KEXINIT of the peer can offer the strict key exchange, and this end always offers it. The KEXINIT
    // is then the first packet of the peer. If a packet came before it, an attacker can take out a packet after the
    // NEWKEYS (CVE-2023-48795).
    if (!s->in.enc)
    {
        s->strict_kex = r->strict;
    }
    if (r->field != KEXINIT_FIELD_DONE || (!s->in.enc && s->strict_kex && ssh_pkt[i].seq_no_recv > 1u))
    {
        return EMBED_FALSE;
    }
    const embed_bool mac_c2s = (embed_bool)(r->tag[KEXINIT_FIELD_CIPHER_C2S - 1u] == SSH_CIPHER_AES256CTR);
    const embed_bool mac_s2c = (embed_bool)(r->tag[KEXINIT_FIELD_CIPHER_S2C - 1u] == SSH_CIPHER_AES256CTR);
    for (embed_u8 field = KEXINIT_FIELD_KEX; field <= KEXINIT_FIELD_COMP_S2C; field++)
    {
        // Both AEAD ciphers have their own MAC. Thus the list of a direction counts only for aes256-ctr
        const embed_bool counts =
            (embed_bool)((field != KEXINIT_FIELD_MAC_C2S || mac_c2s) && (field != KEXINIT_FIELD_MAC_S2C || mac_s2c));
        if (counts && r->pick[field - 1u] == KEXINIT_NO_PICK)
        {
            return EMBED_FALSE;
        }
    }
    // Explicit casts read each tag as the enumerator that its candidate has
    s->kex_alg = (SshKexAlg)r->tag[KEXINIT_FIELD_KEX - 1u];
    s->hostkey_alg = (SshHostkeyAlg)r->tag[KEXINIT_FIELD_HOSTKEY - 1u];
    s->cipher_alg_c2s = r->tag[KEXINIT_FIELD_CIPHER_C2S - 1u];
    s->cipher_alg_s2c = r->tag[KEXINIT_FIELD_CIPHER_S2C - 1u];
    s->mac_alg_c2s = mac_c2s ? r->tag[KEXINIT_FIELD_MAC_C2S - 1u] : (embed_u8)SSH_MAC_HMAC_SHA256;
    s->mac_alg_s2c = mac_s2c ? r->tag[KEXINIT_FIELD_MAC_S2C - 1u] : (embed_u8)SSH_MAC_HMAC_SHA256;
#if PROTOCORE_ENABLE_SSH_ZLIB
    // Comp names its two streams from the server: c2s inflates what arrives, and s2c deflates what goes out. At the
    // client, the client-to-server list is thus the one of the stream that goes out.
    const embed_u8 comp_c2s = r->tag[KEXINIT_FIELD_COMP_C2S - 1u];
    const embed_u8 comp_s2c = r->tag[KEXINIT_FIELD_COMP_S2C - 1u];
    const embed_bool as_client = ssh_pkt[i].is_client;
    Comp.set_s2c(protocore_ssh_comp_span(), i, (SshCompAlg)(as_client ? comp_c2s : comp_s2c));
    Comp.set_c2s(protocore_ssh_comp_span(), i, (SshCompAlg)(as_client ? comp_s2c : comp_c2s));
#endif
    // RFC 4253 sec 7.1: the other party can send its first packet on a guess. When the guesses of the two ends are not
    // the same, this end must ignore that packet.
    s->drop_guessed_kex_pkt = (embed_bool)(r->follows && r->other_guess);
    s->kex_hash = kex_digest(i, ssh_kex_is_sha512(s->kex_alg) ? 1u : 0u);
    return EMBED_TRUE;
}

void protocore_ssh_transport_kexinit_parse(const embed_u8 *work)
{
    const embed_u8 i = SshTransportV.slot;
    const embed_u8 *const payload = SshTransportV.pkt.payload;
    const embed_word len = SshTransportV.pkt.len;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }

    // RFC 4253 sec 9: an exchange starts only when one is not already running. Between our KEXINIT and NEWKEYS one is,
    // and before the identification strings none can. Thus this end refuses a KEXINIT that arrives in those phases, and
    // keeps the state in flight.
    PhaseMachineV.admits_kexinit_args.i = i;
    PhaseMachine.admits_kexinit(work);
    if (!PhaseMachineV.ok || (payload != EMBED_NULL && (len == 0u || payload[0] != SSH_MSG_KEXINIT)))
    {
        SshTransportV.i32 = -1;
        return;
    }
    // A message that passed in parts has no payload here, and the reader took each part
    if (payload != EMBED_NULL)
    {
        kexinit_begin(i, len);
        kexinit_take(i, payload, len);
    }
    if (!kexinit_negotiate(i))
    {
        SshTransportV.i32 = -1;
        return;
    }
    PhaseMachineV.kexinit_done_args.i = i;
    PhaseMachine.kexinit_done(work);
    SshTransportV.i32 = 0;
}

embed_bool ssh_kex_is_sha512(SshKexAlg a)
{
    return a == SSH_KEX_SNTRUP761_X25519;
}

// Method-neutral exchange hash. The hash takes the client/server public values as SSH strings for an ECDH KEX (Q_C,
// Q_S; RFC 8731) or the PQ/T hybrid (C_INIT, S_REPLY). It takes them as mpints for a finite-field DH KEX (e, f; RFC
// 4253 §8). K is an mpint for the classical methods. For the hybrid, K is a plain string, because it is a fixed-length
// HASH output (RFC 4251 §5 / draft-ietf-sshm).
//
// cpub/ spub are big-endian, right-aligned in their buffers. Thus hash_mpint / hash_string give the canonical minimal
// encoding. @p out holds SSH_KEXHASH_MAX_LEN. The call writes the exchange-hash length (32 or 64) to @p out_len. The
// parse of the KEXINIT started the digest. Returns 0, or -1 on a bad connection index.
void protocore_ssh_transport_exchange_hash(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshTransportV.slot;
    const embed_bool pub_is_string = SshTransportV.kexhash.pub_is_string;
    const embed_u8 *cpub = SshTransportV.kexhash.cpub;
    const embed_word cpub_len = SshTransportV.kexhash.cpub_len;
    const embed_u8 *spub = SshTransportV.kexhash.spub;
    const embed_word spub_len = SshTransportV.kexhash.spub_len;
    const embed_u8 *k_be = SshTransportV.kexhash.k_be;
    const embed_word k_len = SshTransportV.kexhash.k_len;
    const embed_u8 *ks = SshTransportV.kexhash.ks;
    const embed_word ks_len = SshTransportV.kexhash.ks_len;
    embed_u8 *out = SshTransportV.kexhash.hash;
    embed_word *out_len = &SshTransportV.kexhash.hash_len;
    const embed_bool k_is_string = SshTransportV.kexhash.k_is_string;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    const SshSession *s = &ssh_sess[i];
    embed_u8 *const hash_work = s->kex_hash;
    if (!ssh_pkt[i].is_client)
    {
        hash_string(hash_work, s->own_kexinit, s->own_kexinit_len); // I_S
    }
    hash_string(hash_work, ks, ks_len); // K_S
    if (pub_is_string)
    {
        hash_string(hash_work, cpub, cpub_len); // Q_C
        hash_string(hash_work, spub, spub_len); // Q_S
    }
    else
    {
        hash_mpint(hash_work, cpub, cpub_len); // e
        hash_mpint(hash_work, spub, spub_len); // f
    }
    if (k_is_string)
    {
        hash_string(hash_work, k_be, k_len); // hybrid: K is a fixed-length HASH output (RFC 4251 string)
    }
    else
    {
        hash_mpint(hash_work, k_be, k_len); // classical: K is an mpint
    }
    SshKexHashV.final_args.out = out;
    SshKexHash.final(hash_work);
    *out_len = SshKexHashV.len;
    mmgr_buf_zero(kex_digest(i, 0u), PROTOCORE_SSH_KEX_HASHES * PROTOCORE_SSH_KEX_HASH_LEN); // the digest took K
    SshTransportV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// Host key validator (RFC 4253 §6.6 key and signature encodings)
// ---------------------------------------------------------------------------

// Parse an "ssh-rsa" public-key blob: string("ssh-rsa") mpint(e) mpint(n).
static embed_bool parse_rsa_pubkey(const embed_u8 *blob, embed_u32 blen, embed_u8 *n_be, embed_u8 *e_be)
{
    embed_word off = 0;
    const embed_u8 *type;
    embed_u32 type_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &type, &type_len))
    {
        return EMBED_FALSE;
    }
    if (type_len != 7 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "ssh-rsa", .bytes = 7) != 0)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *e_mp;
    embed_u32 e_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &e_mp, &e_len) ||
        !protocore_ssh_mpint_fixed(e_mp, e_len, e_be, 4))
    {
        return EMBED_FALSE;
    }
    const embed_u8 *n_mp;
    embed_u32 n_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &n_mp, &n_len) ||
        !protocore_ssh_mpint_fixed(n_mp, n_len, n_be, PROTOCORE_RSA_KEY_BYTES))
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Parse an "ssh-ed25519" public-key blob: string("ssh-ed25519") string(pub32). (RFC 8709 §4)
static embed_bool parse_ed25519_pubkey(const embed_u8 *blob, embed_u32 blen, embed_u8 *pub)
{
    embed_word off = 0;
    const embed_u8 *type;
    embed_u32 type_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &type, &type_len))
    {
        return EMBED_FALSE;
    }
    if (type_len != 11 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "ssh-ed25519", .bytes = 11) != 0)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *pk;
    embed_u32 pk_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &pk, &pk_len) || pk_len != 32)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pub, .src = pk, .bytes = 32);
    return EMBED_TRUE;
}

// Parse an "ecdsa-sha2-nistp256" public-key blob (RFC 5656 §3.1):
//
// ```
//   string("ecdsa-sha2-nistp256") string("nistp256") string(Q = 0x04||X||Y, 65 bytes).
// ```
static embed_bool parse_ecdsa_pubkey(const embed_u8 *blob, embed_u32 blen, embed_u8 *pub)
{
    embed_word off = 0;
    const embed_u8 *type;
    embed_u32 type_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &type, &type_len))
    {
        return EMBED_FALSE;
    }
    if (type_len != 19 ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "ecdsa-sha2-nistp256", .bytes = 19) != 0)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *curve;
    embed_u32 curve_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &curve, &curve_len))
    {
        return EMBED_FALSE;
    }
    if (curve_len != 8 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = curve, .other = "nistp256", .bytes = 8) != 0)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *q;
    embed_u32 q_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &q, &q_len))
    {
        return EMBED_FALSE;
    }
    if (q_len != IDEMIP_ECDSA_P256_PUBLIC_LEN || q[0] != 0x04) // uncompressed point only
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pub, .src = q, .bytes = IDEMIP_ECDSA_P256_PUBLIC_LEN);
    return EMBED_TRUE;
}

// Parse an ECDSA signature blob (RFC 5656 §3.1.2): mpint(r) || mpint(s) -> raw r || s (32 + 32).
static embed_bool parse_ecdsa_sig(const embed_u8 *sig, embed_u32 slen, embed_u8 *out)
{
    embed_word off = 0;
    const embed_u8 *r;
    const embed_u8 *s;
    embed_u32 r_len;
    embed_u32 s_len;
    if (!protocore_ssh_read_string_at(sig, slen, &off, &r, &r_len) ||
        !protocore_ssh_read_string_at(sig, slen, &off, &s, &s_len))
    {
        return EMBED_FALSE;
    }
    return protocore_ssh_mpint_fixed(r, r_len, out, IDEMIP_ECDH_P256_LEN) &&
           protocore_ssh_mpint_fixed(s, s_len, out + IDEMIP_ECDH_P256_LEN, IDEMIP_ECDH_P256_LEN);
}

embed_bool ssh_hostkey_verify(embed_u8 i, const embed_u8 *ks, embed_word ks_len, const embed_u8 *sig,
                              embed_word sig_len, const embed_u8 *h, embed_word h_len)
{
    if (i >= MAX_SSH_CONNS)
    {
        return EMBED_FALSE;
    }
    ssh_pkt_slot_storage(&ssh_pkt[i]);
    // The signature is string(algorithm) || string(raw) (RFC 4253 §6.6); the raw bytes are what the
    // algorithm verifies.
    embed_word soff = 0;
    const embed_u8 *stype = EMBED_NULL;
    embed_u32 stype_len = 0u;
    const embed_u8 *raw = EMBED_NULL;
    embed_u32 raw_len = 0u;
    if (!protocore_ssh_read_string_at(sig, (embed_u32)sig_len, &soff, &stype, &stype_len) ||
        !protocore_ssh_read_string_at(sig, (embed_u32)sig_len, &soff, &raw, &raw_len))
    {
        return EMBED_FALSE;
    }

    // The key material goes in the arena, and not on the worker stack. This runs at the deepest point of the handshake,
    // under the curve and bignum paths.
    mmgr_span n_be = EMBED_CALL(spat.from, SpatiumCfg,
                                .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(
                                    PROTOCORE_RSA_KEY_BYTES, protocore_plain_owner()),
                                .cap = PROTOCORE_RSA_KEY_BYTES);
    mmgr_span e_be = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(4, protocore_plain_owner()), .cap = 4);
    mmgr_span pub = EMBED_CALL(spat.from, SpatiumCfg,
                               .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(
                                   IDEMIP_ECDSA_P256_PUBLIC_LEN, protocore_plain_owner()),
                               .cap = IDEMIP_ECDSA_P256_PUBLIC_LEN);
    mmgr_span ec_sig = EMBED_CALL(spat.from, SpatiumCfg,
                                  .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(
                                      IDEMIP_ECDSA_P256_SIG_LEN, protocore_plain_owner()),
                                  .cap = IDEMIP_ECDSA_P256_SIG_LEN);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = n_be) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = e_be) ||
        !EMBED_CALL(spat.ok, SpatiumCfg, .span = pub) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = ec_sig))
    {
        protocore_plain_guard()->buf_release(ec_sig.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
        return EMBED_FALSE;
    }

    embed_bool ok = EMBED_FALSE;
    switch (ssh_sess[i].hostkey_alg)
    {
    case SSH_HOSTKEY_ED25519:
        ok = parse_ed25519_pubkey(ks, (embed_u32)ks_len, pub.buf) && raw_len == 64 &&
             ssh_ed25519_holds(pub.buf, h, h_len, raw);
        break;
    case SSH_HOSTKEY_ECDSA_NISTP256:
        ok = parse_ecdsa_pubkey(ks, (embed_u32)ks_len, pub.buf) && parse_ecdsa_sig(raw, raw_len, ec_sig.buf) &&
             ssh_ecdsa_holds(pub.buf, h, h_len, ec_sig.buf);
        break;
    case SSH_HOSTKEY_RSA_SHA256:
    case SSH_HOSTKEY_RSA_SHA512: {
        // RFC 8332: the signature hash comes from the negotiated algorithm name, and not from the key blob.
        embed_word rh = IDEMIP_SHA256_LEN;
        if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_RSA_SHA512)
        {
            rh = IDEMIP_SHA512_LEN;
        }
        ok = parse_rsa_pubkey(ks, (embed_u32)ks_len, n_be.buf, e_be.buf);
        if (ok)
        {
            const RsaMessage message = {.text = h, .len = h_len, .digest = rh};
            ok = ssh_rsa_holds(n_be.buf, e_be.buf, &message, raw, raw_len);
        }
        break;
    }
    }
    protocore_plain_guard()->buf_release(ec_sig.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(pub.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
    return ok;
}

// ---------------------------------------------------------------------------
// KEXDH (RFC 4253 §8)
// ---------------------------------------------------------------------------

int ssh_kexdh_parse_init(const embed_u8 *payload, embed_word len, embed_u8 e_be[256])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }

    embed_u32 n = ((embed_u32)payload[1] << 24) | ((embed_u32)payload[2] << 16) | ((embed_u32)payload[3] << 8) |
                  (embed_u32)payload[4];
    // The peer gives n. The sum 5 + n can wrap where embed_word has 32 bits, and the difference cannot.
    if (n > len - 5u)
    {
        return -1;
    }

    const embed_u8 *m = payload + 5;
    embed_word off = 0;
    while (off < n && m[off] == 0) // strip sign/leading-zero bytes
    {
        off++;
    }
    embed_word vlen = n - off;
    if (vlen > 256)
    {
        return -1; // e exceeds 2048 bits
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = e_be, .val = 0, .bytes = 256);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = e_be + (256 - vlen), .src = m + off, .bytes = vlen);
    return 0;
}

// Parse SSH_MSG_KEX_ECDH_INIT (msg 30, shares the number with KEXDH_INIT):
// byte(30) || string(Q_C). Q_C must be exactly 32 bytes for X25519 (RFC 8731).
static int parse_ecdh_init(const embed_u8 *payload, embed_word len, embed_u8 qc[32])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    embed_u32 n = ((embed_u32)payload[1] << 24) | ((embed_u32)payload[2] << 16) | ((embed_u32)payload[3] << 8) |
                  (embed_u32)payload[4];
    if (n != 32 || (embed_word)5 + n > len)
    {
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc, .src = payload + 5, .bytes = 32);
    return 0;
}

// Parse SSH_MSG_KEX_ECDH_INIT for ecdh-sha2-nistp256 (RFC 5656 §4): byte(30) || string(Q_C),
// where Q_C is the 65-byte uncompressed client point 0x04 || X || Y.
static int parse_ecdh_init_p256(const embed_u8 *payload, embed_word len, embed_u8 qc[IDEMIP_ECDSA_P256_PUBLIC_LEN])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    embed_u32 n = ((embed_u32)payload[1] << 24) | ((embed_u32)payload[2] << 16) | ((embed_u32)payload[3] << 8) |
                  (embed_u32)payload[4];
    if (n != IDEMIP_ECDSA_P256_PUBLIC_LEN || (embed_word)5 + n > len)
    {
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc, .src = payload + 5, .bytes = IDEMIP_ECDSA_P256_PUBLIC_LEN);
    return 0;
}

EMBED_STATIC_ASSERT(SSH_RSA_PUBKEY_BLOB_MAX >= 4u + EMBED_SIZEOF(HOSTKEY_ECDSA) + 4u + EMBED_SIZEOF("nistp256") + 4u +
                                                   IDEMIP_ECDSA_P256_PUBLIC_LEN,
                    "the RSA blob must be the longest one, because the buffer of K_S has its size");

// Encode the server host-key blob K_S for the negotiated host-key algorithm.
//
// ```
//   rsa-sha2-256/512     → "ssh-rsa" blob (ssh_rsa_encode_pubkey)
//   ssh-ed25519          → string("ssh-ed25519") || string(pub32)          (RFC 8709 §4)
//   ecdsa-sha2-nistp256  → string(name) || string("nistp256") || string(Q) (RFC 5656 §3.1)
// ```
static int encode_hostkey(embed_u8 i, embed_u8 *ks, embed_word *ks_len, embed_word cap)
{
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ED25519)
    {
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = ks, .cap = cap);
        protocore_ssh_wr_str(&w, (const embed_u8 *)HOSTKEY_ED, EMBED_SIZEOF(HOSTKEY_ED) - 1);
        protocore_ssh_wr_str(&w, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_pub, 32);
        *ks_len = w.pos;
        return 0;
    }
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ECDSA_NISTP256)
    {
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = ks, .cap = cap);
        protocore_ssh_wr_str(&w, (const embed_u8 *)HOSTKEY_ECDSA, EMBED_SIZEOF(HOSTKEY_ECDSA) - 1);
        protocore_ssh_wr_str(&w, (const embed_u8 *)"nistp256", 8); // RFC 5656 curve identifier
        protocore_ssh_wr_str(&w, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_pub,
                             IDEMIP_ECDSA_P256_PUBLIC_LEN);
        *ks_len = w.pos;
        return 0;
    }
    SshRsaV.encode_pubkey_args.out = ks;
    SshRsaV.encode_pubkey_args.out_len = ks_len;
    SshRsaV.encode_pubkey_args.out_cap = cap;
    SshRsa.encode_pubkey(protocore_ssh_rsa_span());
    return SshRsaV.n;
}

// An ECDSA signature blob is two mpints. Each has its length field, one sign octet, and a coordinate.
#define SSH_ECDSA_SIG_BLOB_MAX (2u * (4u + 1u + IDEMIP_ECDH_P256_LEN))
EMBED_STATIC_ASSERT(PROTOCORE_RSA_KEY_BYTES >= SSH_ECDSA_SIG_BLOB_MAX && PROTOCORE_RSA_KEY_BYTES >= 64u,
                    "an RSA signature must be the longest one, because the signature buffer has its size");

// Sign the exchange hash H with the negotiated host key. Writes the raw signature, with no SSH frame, and the name of
// its algorithm. The caller makes the signature blob from the two. @p sig has PROTOCORE_RSA_KEY_BYTES octets, the
// longest signature.
static int sign_hash(embed_u8 i, const embed_u8 *H, embed_word h_len, embed_u8 sig[PROTOCORE_RSA_KEY_BYTES],
                     embed_word *sig_len, const char **sig_name)
{
    ssh_pkt_slot_storage(&ssh_pkt[i]);
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ED25519)
    {
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ED25519_WORK_BYTES);
        if (cell == EMBED_NULL)
        {
            return -1;
        }
        ed25519.sign(cell, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_seed, H, h_len, sig);
        protocore_ssh_work_end(cell);
        *sig_len = 64;
        *sig_name = HOSTKEY_ED; // "ssh-ed25519"
        return 0;
    }
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ECDSA_NISTP256)
    {
        embed_u8 raw[IDEMIP_ECDSA_P256_SIG_LEN]; // r || s (32 + 32)
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ECDSA_P256_WORK_BYTES);
        if (cell == EMBED_NULL)
        {
            return -1;
        }
        const embed_bool ecdsa_ok =
            ecdsa_p256.sign(cell, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_priv, H, h_len, raw);
        protocore_ssh_work_end(cell);
        if (!ecdsa_ok)
        {
            return -1;
        }
        // ECDSA signature blob is mpint(r) || mpint(s) (RFC 5656 §3.1.2).
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = sig, .cap = PROTOCORE_RSA_KEY_BYTES);
        protocore_ssh_wr_mpint(&w, raw, IDEMIP_ECDH_P256_LEN);
        protocore_ssh_wr_mpint(&w, raw + IDEMIP_ECDH_P256_LEN, IDEMIP_ECDH_P256_LEN);
        *sig_len = w.pos;
        *sig_name = HOSTKEY_ECDSA; // "ecdsa-sha2-nistp256"
        return 0;
    }
    // rsa-sha2-512 and rsa-sha2-256 share the one "ssh-rsa" key; the negotiated
    // algorithm only chooses the signature hash (RFC 8332).
    const embed_bool is_sha512 = (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_RSA_SHA512);
    embed_word rh = IDEMIP_SHA256_LEN;
    if (is_sha512)
    {
        rh = IDEMIP_SHA512_LEN;
    }
    SshRsaV.sign_args.msg = H;
    SshRsaV.sign_args.msg_len = h_len;
    SshRsaV.sign_args.hash = rh;
    SshRsaV.sign_args.sig = sig;
    SshRsa.sign(protocore_ssh_rsa_span());
    if (SshRsaV.n != 0)
    {
        return -1;
    }
    *sig_len = PROTOCORE_RSA_KEY_BYTES;
    *sig_name = HOSTKEY_RSA_SHA256;
    if (is_sha512)
    {
        *sig_name = HOSTKEY_RSA_SHA512;
    }
    return 0;
}

// Assemble SSH_MSG_KEXDH_REPLY (== KEX_ECDH_REPLY / KEX_HYBRID_REPLY, msg 31):
//
// ```
//   byte(31) || string(K_S) || (mpint f | string Q_S | string S_REPLY) || string( string(sig_name) || string(sig) )
// ```
static int build_kex_reply(embed_u8 i, const embed_u8 *ks, embed_word ks_len, const embed_u8 *spub, embed_word spub_len,
                           const char *sig_name, const embed_u8 *sig, embed_word sig_len, embed_u8 *out,
                           embed_word *out_len, embed_word cap)
{
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = cap);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXDH_REPLY);
    protocore_ssh_wr_str(&w, ks, ks_len); // K_S
    if (ssh_sess[i].kex_alg == SSH_KEX_DH_GROUP14)
    {
        protocore_ssh_wr_mpint(&w, spub, spub_len); // f (mpint)
    }
    else
    {
        protocore_ssh_wr_str(&w, spub, spub_len); // Q_S (curve25519) or S_REPLY (hybrid), a raw string
    }
    embed_u32 nl = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sig_name, .cap = w.cap);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = 4 + nl + 4 + (embed_u32)sig_len,
               .bytes = 4); // signature blob length
    protocore_ssh_wr_str(&w, (const embed_u8 *)sig_name, nl);
    protocore_ssh_wr_str(&w, sig, sig_len);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return -1;
    }
    *out_len = w.pos;
    return 0;
}

void protocore_ssh_transport_kex_generate(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshTransportV.slot;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    ssh_pkt_slot_storage(&ssh_pkt[i]); // each method below works out of crypto_work
    SshKexAlg a = ssh_sess[i].kex_alg;
    embed_bool curve = (a == SSH_KEX_CURVE25519);
#if PROTOCORE_ENABLE_PQC_KEX || PROTOCORE_ENABLE_SSH_SNTRUP761
    // Each PQ/T hybrid runs X25519 as the classical half.
    curve = curve || (a == SSH_KEX_MLKEM768_X25519) || (a == SSH_KEX_SNTRUP761_X25519);
#endif
    if (curve)
    {
        // X25519 ephemeral: random 32-byte scalar, public = X25519(scalar, base point).
#ifdef PROTOCORE_SSH_KEX_BENCH
        embed_u32 kexgen_t0 = protocore_platform_micros();
#endif
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_X25519_WORK_BYTES);
        const embed_bool drawn = (embed_bool)(cell != EMBED_NULL && protocore_rng_octets(ssh_sess[i].ecdh_sk, 32u));
        if (drawn)
        {
            x25519.public_key(cell, ssh_sess[i].ecdh_sk, ssh_sess[i].ecdh_pk);
        }
        protocore_ssh_work_end(cell);
#ifdef PROTOCORE_SSH_KEX_BENCH
        protocore_ssh_kex_bench.last_kexgen_us = (long long)(protocore_platform_micros() - kexgen_t0);
#endif
        SshTransportV.i32 = -1;
        if (drawn)
        {
            SshTransportV.i32 = 0;
        }
        return;
    }
    if (a == SSH_KEX_ECDH_NISTP256)
    {
        // P-256 ECDH ephemeral: a random scalar d in [1, n) stored in ecdh_sk. The call ssh_kexdh_handle derives the
        // 65-byte public point Q_S = d*G again, and thus the session needs no curve-specific field.
        embed_u8 qtmp[IDEMIP_ECDH_P256_PUBLIC_LEN];
        SshTransportV.i32 = -1;
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ECDH_P256_WORK_BYTES);
        if (cell != EMBED_NULL && ecdh_p256.generate(cell, protocore_rng_octets, ssh_sess[i].ecdh_sk, qtmp))
        {
            SshTransportV.i32 = 0;
        }
        protocore_ssh_work_end(cell);
        return;
    }
    SshTransportV.i32 = ssh_dh_generate(i);
}

#if PROTOCORE_ENABLE_PQC_KEX
// mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex). It takes the SSH_MSG_KEX_HYBRID_INIT of the client: byte
// 30 || string C_INIT, with C_INIT = ek(1184) || Q_C(32). It runs ML-KEM-Encaps to the key of the peer, and X25519
// against Q_C. It then combines K = SHA256(K_PQ || K_CL). Writes S_REPLY = ciphertext(1088) || Q_S(32) and the 32-byte
// shared secret. Returns 0, or -1 on a malformed C_INIT, bad ML-KEM key, or low-order point.
static int hybrid_mlkem_x25519(embed_u8 i, const embed_u8 *payload, embed_word len,
                               embed_u8 s_reply[IDEMIP_ML_KEM_CIPHER_LEN + 32], embed_u8 k_out[32])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    embed_u32 n = ((embed_u32)payload[1] << 24) | ((embed_u32)payload[2] << 16) | ((embed_u32)payload[3] << 8) |
                  (embed_u32)payload[4];
    if (n != IDEMIP_ML_KEM_PUBLIC_LEN + 32 || (embed_word)5 + n > len)
    {
        return -1;
    }
    const embed_u8 *ek = payload + 5;                            // C_PK2: ML-KEM-768 encapsulation key
    const embed_u8 *qc = payload + 5 + IDEMIP_ML_KEM_PUBLIC_LEN; // C_PK1: client X25519 public

    embed_u8 k_pq[IDEMIP_ML_KEM_SHARED_LEN];
    embed_u8 k_cl[32];
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ML_KEM_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return -1;
    }
    // The ciphertext goes to the first 1088 octets of s_reply. FIPS 203 sec 7.2 refuses a malformed key.
    const embed_bool sealed = ml_kem.encaps(cell, protocore_rng_octets, ek, IDEMIP_ML_KEM_PUBLIC_LEN, s_reply, k_pq);
    protocore_ssh_work_end(cell);
    if (!sealed || !ssh_x25519_shared(ssh_sess[i].ecdh_sk, qc, k_cl))
    {
        mmgr_buf_zero(k_pq, EMBED_SIZEOF(k_pq));
        mmgr_buf_zero(k_cl, EMBED_SIZEOF(k_cl));
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_reply + IDEMIP_ML_KEM_CIPHER_LEN, .src = ssh_sess[i].ecdh_pk,
               .bytes = 32); // S_PK1: server X25519 public

    if (!ssh_mlkem_join(k_pq, k_cl, k_out)) // K = SHA256(K_PQ || K_CL) (RFC 9370 concat combiner)
    {
        return -1;
    }
    return 0;
}
#endif // PROTOCORE_ENABLE_PQC_KEX (ML-KEM hybrid)

#if PROTOCORE_ENABLE_SSH_SNTRUP761
// sntrup761x25519-sha512@openssh.com. It takes C_INIT: byte 30 || string, with string = sntrup761_pk(1158) || Q_C(32).
// It runs sntrup761-Encaps to the key of the peer, and X25519 against Q_C. It then combines K = SHA512(K_PQ || K_CL)
// (64 bytes). Writes S_REPLY = ciphertext(1039) || Q_S(32) and the 64-byte shared secret. Returns 0, or -1 on a
// malformed C_INIT or a low-order X25519 point.
static int hybrid_sntrup761_x25519(embed_u8 i, const embed_u8 *payload, embed_word len,
                                   embed_u8 s_reply[IDEMIP_SNTRUP761_CIPHER_LEN + 32], embed_u8 k_out[64])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    embed_u32 n = ((embed_u32)payload[1] << 24) | ((embed_u32)payload[2] << 16) | ((embed_u32)payload[3] << 8) |
                  (embed_u32)payload[4];
    if (n != IDEMIP_SNTRUP761_PUBLIC_LEN + 32 || (embed_word)5 + n > len)
    {
        return -1;
    }
    const embed_u8 *pk = payload + 5;                               // C_PK2: sntrup761 public key
    const embed_u8 *qc = payload + 5 + IDEMIP_SNTRUP761_PUBLIC_LEN; // C_PK1: client X25519 public

    embed_u8 k_pq[IDEMIP_SNTRUP761_SHARED_LEN];
    embed_u8 k_cl[32];
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_SNTRUP761_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return -1;
    }
    // The ciphertext goes to the first 1039 octets of s_reply.
    const embed_bool sealed =
        sntrup761.encaps(cell, protocore_rng_octets, pk, IDEMIP_SNTRUP761_PUBLIC_LEN, s_reply, k_pq);
    protocore_ssh_work_end(cell);
    if (!sealed || !ssh_x25519_shared(ssh_sess[i].ecdh_sk, qc, k_cl))
    {
        mmgr_buf_zero(k_pq, EMBED_SIZEOF(k_pq));
        mmgr_buf_zero(k_cl, EMBED_SIZEOF(k_cl));
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_reply + IDEMIP_SNTRUP761_CIPHER_LEN, .src = ssh_sess[i].ecdh_pk,
               .bytes = 32); // S_PK1: server X25519 public

    if (!ssh_sntrup_join(k_pq, k_cl, k_out)) // K = SHA512(K_PQ || K_CL) (RFC 9370 concat combiner)
    {
        return -1;
    }
    return 0;
}
#endif // PROTOCORE_ENABLE_SSH_SNTRUP761

void protocore_ssh_transport_kexdh_reply(const embed_u8 *work)
{
    const embed_u8 i = SshTransportV.slot;
    const embed_u8 *payload = SshTransportV.pkt.payload;
    const embed_word len = SshTransportV.pkt.len;
    embed_u8 *reply_out = SshTransportV.out_args.out;
    embed_word *reply_len = &SshTransportV.out_args.out_len;
    const embed_word cap = SshTransportV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    const SshSession *s = &ssh_sess[i];
    ssh_pkt_slot_storage(&ssh_pkt[i]); // each method below works out of crypto_work
#ifdef PROTOCORE_SSH_KEX_BENCH
    embed_u32 kexreply_t0 = protocore_platform_micros();
#endif

    // 1. Shared secret K + the two public values, for each negotiated KEX method. The pointers cpub_p / spub_p point at
    //    the values in the hash H. Those are local buffers for DH / curve, and the larger C_INIT / S_REPLY blobs for
    //    the hybrid. The pair k_hash / k_hash_len selects the encoding of K. It is an mpint for DH / curve, and a fixed
    //    32-byte string for the hybrid. The buffer k_be holds K right-aligned. Thus hash_mpint / the KDF strip it to
    //    its minimal form.
    embed_u8 k_be[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = k_be, .val = 0, .bytes = EMBED_SIZEOF(k_be));
    embed_u8 cpub[256];
    embed_u8 spub[256]; // client / server public value (right-aligned) for DH / curve25519
    const embed_u8 *cpub_p = cpub;
    const embed_u8 *spub_p = spub;
    embed_word cpub_len = 256;
    embed_word spub_len = 256;
    const embed_u8 *k_hash = k_be;
    embed_word k_hash_len = 256;
    embed_bool pub_is_string = EMBED_FALSE;
    embed_bool k_is_string = EMBED_FALSE;
#if SSH_S_REPLY_MAX
    embed_u8 s_reply[SSH_S_REPLY_MAX]; // hybrid S_REPLY = ciphertext || Q_S(32)
#endif

    if (s->kex_alg == SSH_KEX_CURVE25519)
    {
        // curve25519-sha256 (RFC 8731): K = X25519(sk, Q_C); Q_C/Q_S hashed as strings.
        embed_u8 qc[32];
        embed_u8 kk[32];
        if (parse_ecdh_init(payload, len, qc) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        if (!ssh_x25519_shared(s->ecdh_sk, qc, kk))
        {
            mmgr_buf_zero(kk, EMBED_SIZEOF(kk));
            SshTransportV.i32 = -1;
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = k_be + (256 - 32), .src = kk, .bytes = 32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cpub, .src = qc, .bytes = 32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spub, .src = s->ecdh_pk, .bytes = 32);
        cpub_len = 32;
        spub_len = 32;
        pub_is_string = EMBED_TRUE;
        mmgr_buf_zero(kk, EMBED_SIZEOF(kk));
    }
#if PROTOCORE_ENABLE_PQC_KEX
    else if (s->kex_alg == SSH_KEX_MLKEM768_X25519)
    {
        // mlkem768x25519-sha256: K = SHA256(K_PQ || K_CL); C_INIT / S_REPLY and K hashed as strings.
        if (hybrid_mlkem_x25519(i, payload, len, s_reply, k_be + (256 - 32)) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        cpub_p = payload + 5; // C_INIT (ek || Q_C), hashed verbatim as a string
        cpub_len = IDEMIP_ML_KEM_PUBLIC_LEN + 32;
        spub_p = s_reply; // S_REPLY (ciphertext || Q_S)
        spub_len = IDEMIP_ML_KEM_CIPHER_LEN + 32;
        k_hash = k_be + (256 - 32); // K is exactly 32 bytes, string-encoded (not mpint)
        k_hash_len = 32;
        pub_is_string = EMBED_TRUE;
        k_is_string = EMBED_TRUE;
    }
#endif // PROTOCORE_ENABLE_PQC_KEX (ML-KEM dispatch)
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    else if (s->kex_alg == SSH_KEX_SNTRUP761_X25519)
    {
        // sntrup761x25519-sha512: K = SHA512(K_PQ || K_CL) (64 bytes); C_INIT / S_REPLY and K are strings.
        if (hybrid_sntrup761_x25519(i, payload, len, s_reply, k_be + (256 - 64)) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        cpub_p = payload + 5; // C_INIT (sntrup761_pk || Q_C), hashed verbatim as a string
        cpub_len = IDEMIP_SNTRUP761_PUBLIC_LEN + 32;
        spub_p = s_reply; // S_REPLY (ciphertext || Q_S)
        spub_len = IDEMIP_SNTRUP761_CIPHER_LEN + 32;
        k_hash = k_be + (256 - 64); // K is exactly 64 bytes (SHA-512), string-encoded
        k_hash_len = 64;
        pub_is_string = EMBED_TRUE;
        k_is_string = EMBED_TRUE;
    }
#endif // PROTOCORE_ENABLE_SSH_SNTRUP761
    else if (s->kex_alg == SSH_KEX_ECDH_NISTP256)
    {
        // ecdh-sha2-nistp256 (RFC 5656 §4): K = X(d_S * Q_C). Q_C/Q_S are 65-byte point strings; K an mpint.
        embed_u8 qc[IDEMIP_ECDSA_P256_PUBLIC_LEN];
        if (parse_ecdh_init_p256(payload, len, qc) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        embed_u8 qs[IDEMIP_ECDSA_P256_PUBLIC_LEN];
        embed_u8 kk[IDEMIP_ECDH_P256_LEN];
        // Derive the ephemeral public Q_S again, then the shared secret. The exchange refuses a Q_C off the curve and a
        // product at infinity (RFC 5656 sec 4).
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ECDH_P256_WORK_BYTES);
        const embed_bool agreed = (embed_bool)(cell != EMBED_NULL && ecdh_p256.public_key(cell, s->ecdh_sk, qs) &&
                                               ecdh_p256.shared(cell, s->ecdh_sk, qc, kk));
        protocore_ssh_work_end(cell);
        if (!agreed)
        {
            SshTransportV.i32 = -1;
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = k_be + (256 - IDEMIP_ECDH_P256_LEN), .src = kk,
                   .bytes = IDEMIP_ECDH_P256_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cpub, .src = qc, .bytes = IDEMIP_ECDSA_P256_PUBLIC_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spub, .src = qs, .bytes = IDEMIP_ECDSA_P256_PUBLIC_LEN);
        cpub_len = IDEMIP_ECDSA_P256_PUBLIC_LEN;
        spub_len = IDEMIP_ECDSA_P256_PUBLIC_LEN;
        pub_is_string = EMBED_TRUE;
        mmgr_buf_zero(kk, EMBED_SIZEOF(kk));
    }
    else
    {
        // diffie-hellman-group14-sha256 (RFC 4253 §8): K = e^y mod p; e/f are mpints.
        embed_u8 e_be[256];
        if (ssh_kexdh_parse_init(payload, len, e_be) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        if (!ssh_group14_shared(ssh_dh[i].y, IDEMIP_DH_GROUP14_LEN, e_be, EMBED_SIZEOF(e_be), k_be))
        {
            SshTransportV.i32 = -1;
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cpub, .src = e_be, .bytes = 256);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spub, .src = ssh_dh[i].f, .bytes = 256);
    }

    // 2. Host-key blob K_S (per negotiated host-key algorithm).
    embed_u8 ks[SSH_RSA_PUBKEY_BLOB_MAX];
    embed_word ks_len = 0;
    if (encode_hostkey(i, ks, &ks_len, EMBED_SIZEOF(ks)) != 0)
    {
        mmgr_buf_zero(k_be, EMBED_SIZEOF(k_be));
        SshTransportV.i32 = -1;
        return;
    }

    // 3. Exchange hash H (SHA-256 or SHA-512 per the KEX method); capture the session id on first KEX.
    const embed_bool is512 = ssh_kex_is_sha512(s->kex_alg);
    SshTransportV.slot = i;
    SshTransportV.kexhash.pub_is_string = pub_is_string;
    SshTransportV.kexhash.cpub = cpub_p;
    SshTransportV.kexhash.cpub_len = cpub_len;
    SshTransportV.kexhash.spub = spub_p;
    SshTransportV.kexhash.spub_len = spub_len;
    SshTransportV.kexhash.k_be = k_hash;
    SshTransportV.kexhash.k_len = k_hash_len;
    SshTransportV.kexhash.ks = ks;
    SshTransportV.kexhash.ks_len = ks_len;
    SshTransportV.kexhash.k_is_string = k_is_string;
    protocore_ssh_transport_exchange_hash(work);
    const embed_u8 *const H = SshTransportV.kexhash.hash;
    const embed_word h_len = SshTransportV.kexhash.hash_len;
    ssh_session_id_latch(i, H, h_len);

    // 4. Sign H with the negotiated host key (rsa-sha2-512/256 or ssh-ed25519).
    embed_u8 sig[PROTOCORE_RSA_KEY_BYTES]; // 256 bytes: fits an RSA-2048 sig and a 64-byte ed25519 sig
    embed_word sig_len = 0;
    const char *sig_name = EMBED_NULL;
    if (sign_hash(i, H, h_len, sig, &sig_len, &sig_name) != 0)
    {
        mmgr_buf_zero(k_be, EMBED_SIZEOF(k_be));
        SshTransportV.i32 = -1;
        return;
    }

    // 5. Assemble the reply, then derive the six session keys (id fixed at first KEX's H).
    if (build_kex_reply(i, ks, ks_len, spub_p, spub_len, sig_name, sig, sig_len, reply_out, reply_len, cap) != 0)
    {
        mmgr_buf_zero(k_be, EMBED_SIZEOF(k_be));
        SshTransportV.i32 = -1;
        return;
    }
    const SshKdfInputs kdf_in = {.work = ssh_pkt[i].crypto_work,
                                 .K_be = k_be,
                                 .H = H,
                                 .session_id = s->session_id,
                                 .h_len = h_len,
                                 .sid_len = s->session_id_len,
                                 .k_is_string = k_is_string,
                                 .is512 = is512};
    ssh_kex_install_keys(i, &kdf_in);
    mmgr_buf_zero(k_be, EMBED_SIZEOF(k_be));

    PhaseMachineV.kex_done_args.i = i;
    PhaseMachine.kex_done(work);
#ifdef PROTOCORE_SSH_KEX_BENCH
    protocore_ssh_kex_bench.last_kexreply_us = (long long)(protocore_platform_micros() - kexreply_t0);
    protocore_ssh_kex_bench.kex_count++;
#endif
    SshTransportV.i32 = 0;
    return;
}

void protocore_ssh_transport_newkeys_sent(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshTransportV.slot;
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    // This end sent its SSH_MSG_NEWKEYS. The outbound direction now encrypts, with the epoch that this exchange derived
    // (RFC 4253 sec 7.3). The send also closes the sec 7.1 window that this end opened with its KEXINIT.
    ssh_sess[i].out.epoch = 1u - ssh_sess[i].out.epoch;
    ssh_sess[i].out.enc = EMBED_TRUE;
    PhaseMachineV.newkeys_out_args.i = i;
    PhaseMachine.newkeys_out(work);
    if (ssh_sess[i].strict_kex)
    {
        ssh_pkt[i].seq_no_send = 0u; // the strict key exchange counts from zero after each NEWKEYS
    }
#if PROTOCORE_ENABLE_SSH_ZLIB
    // RFC 4253 sec 6.2: the outbound compression context starts again after each key exchange.
    Comp.newkeys_sent(protocore_ssh_comp_span(), i);
#endif
}

void protocore_ssh_transport_newkeys_complete(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshTransportV.slot;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    // RFC 4253 sec 7.3: NEWKEYS ends a key exchange. Thus a NEWKEYS that arrives in another phase ends nothing, and the
    // connection goes down.
    PhaseMachineV.admits_newkeys_args.i = i;
    PhaseMachine.admits_newkeys(work);
    if (!PhaseMachineV.ok)
    {
        SshTransportV.i32 = -1;
        return;
    }
    // This end received the SSH_MSG_NEWKEYS of the peer. The inbound direction now decrypts, with the epoch that this
    // exchange derived (RFC 4253 sec 7.3). Here, both directions have their keys, because the server always sends its
    // NEWKEYS first. Thus the KEX is complete.
    ssh_sess[i].in.epoch = 1u - ssh_sess[i].in.epoch;
    ssh_sess[i].in.enc = EMBED_TRUE;
    if (ssh_sess[i].strict_kex)
    {
        ssh_pkt[i].seq_no_recv = 0u;
    }
#if PROTOCORE_ENABLE_SSH_ZLIB
    // Sec 6.2: the inbound context starts again too. The SSH_MSG_NEWKEYS of the peer used the state from before it.
    Comp.newkeys_received(protocore_ssh_comp_span(), i);
#endif
    // Both directions are on the new epoch. Thus the old one goes back. Its whole
    // stride in the span of the connection becomes zero (RFC 4253 sec 7.3).
    if (ssh_sess[i].in.epoch == ssh_sess[i].out.epoch)
    {
        SshKeyMat *old = &ssh_keys[i][1u - ssh_sess[i].in.epoch];
        mmgr_buf_zero(old->chacha_key_c2s, SSH_EPOCH_STRIDE); // the epoch opens the run it names
        old->mac_mode_c2s = 0;
        old->mac_mode_s2c = 0;
        old->cipher_mode_c2s = 0;
        old->cipher_mode_s2c = 0;
        old->active = EMBED_FALSE;
    }
    // On the first KEX advance to the service phase; on a re-key the connection
    // is already authenticated. Thus resume the open (channel) phase.
    PhaseMachineV.newkeys_done_args.i = i;
    PhaseMachine.newkeys_done(work);
    // The volume budget and the time budget start from this completed KEX. Without the strict key exchange, a sequence
    // number never goes back (RFC 4253 sec 6.4). Thus the volume is the distance from the numbers of this time.
    ssh_sess[i].last_kex_ms = Clock.ms;
    ssh_sess[i].last_kex_seq_send = ssh_pkt[i].seq_no_send;
    ssh_sess[i].last_kex_seq_recv = ssh_pkt[i].seq_no_recv;
    SshTransportV.i32 = 0;
    return;
}

void protocore_ssh_transport_rekey_due(const embed_u8 *work)
{
    (void)work;
    const embed_u32 seq_send = SshTransportV.rekey.seq_send;
    const embed_u32 seq_recv = SshTransportV.rekey.seq_recv;
    const embed_u32 elapsed_ms = SshTransportV.rekey.elapsed_ms;
    const embed_u32 pkt_threshold = SshTransportV.rekey.pkt_threshold;
    const embed_u32 time_threshold_ms = SshTransportV.rekey.time_threshold_ms;
    if (seq_send >= pkt_threshold || seq_recv >= pkt_threshold)
    {
        SshTransportV.ok = EMBED_TRUE;
        return; // volume budget (RFC 4253 sec 9: ~1 GB)
    }
    if (time_threshold_ms && elapsed_ms >= time_threshold_ms)
    {
        SshTransportV.ok = EMBED_TRUE;
        return; // time budget (~1 hour)
    }
    SshTransportV.ok = EMBED_FALSE;
    return;
}

void protocore_ssh_transport_begin_rekey(const embed_u8 *work)
{
    const embed_u8 i = SshTransportV.slot;
    embed_u8 *out = SshTransportV.out_args.out;
    embed_word *out_len = &SshTransportV.out_args.out_len;
    const embed_word cap = SshTransportV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    // Fresh server KEXINIT (re-stores I_S for the new exchange hash).
    SshTransportV.slot = i;
    SshTransportV.out_args.out = out;
    SshTransportV.out_args.cap = cap;
    protocore_ssh_transport_kexinit_build(work);
    *out_len = SshTransportV.out_args.out_len;
    if (SshTransportV.i32 != 0)
    {
        SshTransportV.i32 = -1;
        return;
    }
    // New ephemeral for forward secrecy across the re-key (re-generated for the finally
    // negotiated method once the peer's KEXINIT arrives; see the KEXINIT dispatch).
    SshTransportV.slot = i;
    protocore_ssh_transport_kex_generate(work);
    if (SshTransportV.i32 != 0)
    {
        SshTransportV.i32 = -1;
        return;
    }
    PhaseMachineV.rekey_begin_args.i = i;
    PhaseMachine.rekey_begin(work);
    SshTransportV.i32 = 0;
    return;
}

// The RFC 4253 transitions, named. One instance.
// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshTransportVars SshTransportV;
// ---------------------------------------------------------------------------
// RFC 4253 sec 6 - binary packet protocol: framing, encryption, MAC, reassembly
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// The state of each connection
// ---------------------------------------------------------------------------

SshPacketState ssh_pkt[MAX_SSH_CONNS];

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// Compute the padding needed so that (5 + payload_len + padding) is a
// multiple of 16 (AES block size). Minimum padding = 4 bytes (RFC 4253 §6).
static embed_word compute_padding(embed_word payload_len)
{
    embed_word total = 5 + payload_len; // 4-byte length + 1-byte padding_len + payload
    embed_word remainder = total % 16;
    embed_word padding = (remainder == 0) ? 0 : (16 - remainder);
    if (padding < 4)
    {
        padding += 16;
    }
    return padding;
}

// The connection index of @p s, which points into ssh_pkt[]. The memory map of the connection uses it as its key.
static inline embed_u8 pkt_slot(const SshPacketState *s)
{
    return (embed_u8)(s - ssh_pkt);
}

void ssh_pkt_slot_storage(SshPacketState *s)
{
    if (s->tx_wire != EMBED_NULL)
    {
        return;
    }
    embed_u8 *const base = Ssh.conn_slot(protocore_ssh_span(), pkt_slot(s));
    s->tx_wire = base + SSH_OFF_WIRE;
    s->mac_work = base + SSH_OFF_MAC_WORK;
    s->cipher_work = base + SSH_OFF_CIPHER_WORK;
    s->crypto_work = base + SSH_OFF_CRYPTO_WORK;
    s->rx_buf = base + SSH_OFF_RX_ASM;
}

// aes256-ctr over @p len octets at @p data, in place. The counter at @p counter is one number of 16 octets, and it
// moves to the next packet (RFC 4344 sec 4). The work is the region of the cipher. A key of 32 octets has no refusal,
// and a counter of 16 octets has none.
static void ssh_ctr_crypt(embed_u8 *work, const embed_u8 *key, embed_u8 *counter, embed_u8 *data, embed_word len)
{
    (void)aes_ctr.key(work, key, IDEMIP_AES256_KEY_LEN);
    (void)aes_ctr.crypt(work, counter, IDEMIP_AES_BLOCK, data, data, len);
    mmgr_buf_zero(work, IDEMIP_AES_CTR_WORK_BYTES);
}

// The packet_length in the first 4 octets at @p wire, under the block of the counter. The counter does not move.
static embed_u32 ssh_ctr_length(embed_u8 *work, const embed_u8 *key, const embed_u8 *counter, const embed_u8 *wire)
{
    embed_u8 *const stream = work + IDEMIP_AES_CTR_WORK_BYTES;
    (void)aes_ctr.key(work, key, IDEMIP_AES256_KEY_LEN);
    aes_ctr.encrypt(work, counter, stream);
    const embed_u32 length = read_u32_be(wire) ^ read_u32_be(stream);
    mmgr_buf_zero(work, IDEMIP_AES_CTR_WORK_BYTES);
    mmgr_buf_zero(stream, IDEMIP_AES_BLOCK);
    return length;
}

// The record of a packet of aes256-gcm@openssh.com at @p packet, in place. The length field is the additional
// authenticated data, and the @p len octets behind it are the text. The nonce is the low 12 octets of the IV.
static AeadRecord ssh_gcm_record(const embed_u8 *iv, embed_u8 *packet, embed_word len)
{
    const AeadRecord record = {.nonce = iv,
                               .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                               .aad = packet,
                               .aad_len = 4u,
                               .in = packet + 4,
                               .len = len,
                               .out = packet + 4};
    return record;
}

// RFC 5647 sec 7.1: the last 8 octets of the nonce are the invocation counter, which goes up by one for each packet.
static void ssh_gcm_next(embed_u8 *iv)
{
    const embed_u64 count = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = iv + 4, .width = MMGR_ENDIAN_64);

    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = iv + 4, .val = count + 1u, .width = MMGR_ENDIAN_64);
}

// Compute the MAC over 4-byte seq_no || buf with the HMAC that mac_mode names, in the own bytes of the connection. For
// E&M the buf is the plaintext packet; for ETM it is the length field || ciphertext. Writes ssh_mac_len() bytes.
static void compute_mac_mode(embed_u8 mac_mode, embed_u8 *work, const embed_u8 *mac_key, embed_u32 seq_no,
                             const embed_u8 *buf, embed_word buf_len, embed_u8 *mac_out)
{
    embed_u8 seq_be[4];
    write_u32_be(seq_be, seq_no);
    if (mac_mode == SSH_MAC_HMAC_SHA512 || mac_mode == SSH_MAC_HMAC_SHA512_ETM)
    {
        sha512.hmac_begin(work, mac_key, 64);
        sha512.take(work, seq_be, 4);
        sha512.take(work, buf, buf_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac_out, .src = sha512.hmac_finish(work), .bytes = IDEMIP_SHA512_LEN);
    }
    else
    {
        sha256.hmac_begin(work, mac_key, 32);
        sha256.take(work, seq_be, 4);
        sha256.take(work, buf, buf_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac_out, .src = sha256.hmac_finish(work), .bytes = IDEMIP_SHA256_LEN);
    }
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

void ssh_pkt_init(embed_u8 i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    SshPacketState *s = &ssh_pkt[i];
    // The wire buffer is a persistent borrow, bound to the connection index, and not to the connection itself. It never
    // goes back. Thus it carries across to the next connection at this index.
    embed_u8 *wire = s->tx_wire;
    embed_u8 *macw = s->mac_work;
    embed_u8 *ciphw = s->cipher_work;
    embed_u8 *kexw = s->crypto_work;
    embed_u8 *rx = s->rx_buf;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0,
               .bytes = EMBED_SIZEOF(*s)); // is_client defaults false = server role
    s->tx_wire = wire;
    s->mac_work = macw;
    s->cipher_work = ciphw;
    s->crypto_work = kexw;
    s->rx_buf = rx;
}

void ssh_conn_wipe(embed_u8 i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    ssh_keymat_wipe(i); // first: a context of the accelerator needs more than zeros
#if PROTOCORE_ENABLE_SSH_ZLIB
    Comp.reset(protocore_ssh_comp_span(), i);
#endif
    mmgr_buf_zero(Ssh.conn_slot(protocore_ssh_span(), i), SSH_SLOT_BORROW);
    mmgr_buf_zero(&ssh_sess[i], EMBED_SIZEOF(SshSession));
    ssh_pkt_init(i);
}

void ssh_pkt_set_client(embed_u8 i)
{
    if (i < MAX_SSH_CONNS)
    {
        ssh_pkt[i].is_client = EMBED_TRUE;
    }
}

// ---------------------------------------------------------------------------
// Emit: frame one packet into the secure pool and raise the flag a worker drains
// ---------------------------------------------------------------------------

// RFC 4253 sec 7.1: between its SSH_MSG_KEXINIT and its SSH_MSG_NEWKEYS, a party can send only three groups of
// messages. These are the transport layer generic messages (1 to 19), but not SSH_MSG_SERVICE_REQUEST and
// SSH_MSG_SERVICE_ACCEPT. They are also the algorithm negotiation messages (20 to 29), but not more SSH_MSG_KEXINIT
// messages. The last group is the messages of the key exchange method (30 to 49).
static embed_bool kex_window_admits(embed_u8 msg)
{
    if (msg >= 30u && msg <= 49u)
    {
        return EMBED_TRUE; // key exchange method messages
    }
    if (msg >= 20u && msg <= 29u)
    {
        return msg != SSH_MSG_KEXINIT; // negotiation, but not a further KEXINIT
    }
    if (msg >= 1u && msg <= 19u)
    {
        return msg != SSH_MSG_SERVICE_REQUEST && msg != SSH_MSG_SERVICE_ACCEPT;
    }
    return EMBED_FALSE; // 50 and up: userauth and the connection protocol wait for NEWKEYS
}

// True when connection @p i, which is in the pool, can put a message of this number on the wire now. The window opens
// when this end sends its KEXINIT, and not when an exchange starts. At the start of an exchange, this end did not send
// its own KEXINIT yet.
static embed_bool ssh_may_send(embed_u8 i, embed_u8 msg)
{
    PhaseMachineV.window_open_args.i = i;
    PhaseMachine.window_open(protocore_ssh_transport_span());
    return !PhaseMachineV.ok || kex_window_admits(msg);
}

int ssh_pkt_emit(embed_u8 i, const embed_u8 *payload, embed_word len, const SshDir *dir)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    if (len < 1 || !ssh_may_send(i, payload[0]))
    {
        return -1;
    }
    SshPacketState *s = &ssh_pkt[i];

    // The wire lives in the secure pool because the payload it carries is the session's own
    // plaintext until the cipher runs over it.
    ssh_pkt_slot_storage(s);

    // A packet is already in its frame, and the drain did not send it yet. Append this one after it. The wire of the
    // connection holds two (SSH_WIRE_CAP). Thus a server pair with frames back-to-back leaves on the same drain, and
    // the second does not drop. The fill point is tx_len; ssh_pkt_send frames from there and bumps the send sequence.
    // Thus the two packets carry consecutive seq numbers.
    embed_word off = 0;
    if (s->tx_ready)
    {
        off = s->tx_len;
    }
    embed_word wlen = 0;
    if (ssh_pkt_send(i, payload, len, s->tx_wire + off, &wlen, SSH_WIRE_CAP - off, dir) != 0)
    {
        return -1;
    }
    s->tx_len = off + wlen;
    if (!s->tx_ready)
    {
        s->tx_off = 0;
        s->tx_ready = EMBED_TRUE;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Direction-aware key selection (RFC 4253 §7.2 names keys by direction, not role)
// ---------------------------------------------------------------------------
// A client sends c2s and receives s2c, and a server is the mirror. The selection of the key set through
// these keeps one send and one receive implementation correct for both roles.

static inline const embed_u8 *km_send_chacha(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->chacha_key_c2s : km->chacha_key_s2c;
}
static inline const embed_u8 *km_recv_chacha(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->chacha_key_s2c : km->chacha_key_c2s;
}
static inline const embed_u8 *km_send_aes_key(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_key_c2s : km->aes_key_s2c;
}
static inline embed_u8 *km_send_aes_iv(SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_iv_c2s : km->aes_iv_s2c;
}
static inline const embed_u8 *km_recv_aes_key(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_key_s2c : km->aes_key_c2s;
}
static inline embed_u8 *km_recv_aes_iv(SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_iv_s2c : km->aes_iv_c2s;
}
static inline const embed_u8 *km_send_mac(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->mac_key_c2s : km->mac_key_s2c;
}
static inline const embed_u8 *km_recv_mac(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->mac_key_s2c : km->mac_key_c2s;
}
// The negotiation selects the cipher and the MAC for each direction (RFC 4253 sec 7.1). Thus the mode travels with the
// key set: what we send under, and what we expect to receive under.
static inline embed_u8 km_send_cipher(const SshKeyMat *km, embed_bool cli)
{
    if (cli)
    {
        return km->cipher_mode_c2s;
    }
    return km->cipher_mode_s2c;
}
static inline embed_u8 km_recv_cipher(const SshKeyMat *km, embed_bool cli)
{
    if (cli)
    {
        return km->cipher_mode_s2c;
    }
    return km->cipher_mode_c2s;
}
static inline embed_u8 km_send_mac_mode(const SshKeyMat *km, embed_bool cli)
{
    if (cli)
    {
        return km->mac_mode_c2s;
    }
    return km->mac_mode_s2c;
}
static inline embed_u8 km_recv_mac_mode(const SshKeyMat *km, embed_bool cli)
{
    if (cli)
    {
        return km->mac_mode_s2c;
    }
    return km->mac_mode_c2s;
}

// ---------------------------------------------------------------------------
// Send
// ---------------------------------------------------------------------------

int ssh_pkt_send_at(embed_u8 i, embed_u8 *out, embed_word payload_len, embed_word *out_len, embed_word out_cap,
                    const SshDir *dir)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    if (payload_len < 1)
    {
        return -1;
    }
    // The build of the payload is in place at SSH_WIRE_PAYLOAD_OFF. Thus its message number is there.
    const embed_u8 msg_no = out[SSH_WIRE_PAYLOAD_OFF];
    if (!ssh_may_send(i, msg_no))
    {
        return -1;
    }
    if (msg_no == SSH_MSG_KEXINIT)
    {
        PhaseMachineV.kexinit_out_args.i = i;
        PhaseMachine.kexinit_out(protocore_ssh_transport_span());
    }
    SshPacketState *s = &ssh_pkt[i];
    SshKeyMat *km = &ssh_keys[i][dir->epoch];

    // Sequence overflow guard.
    if (s->seq_no_send >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        return -1;
    }

    ssh_pkt_slot_storage(s);

#if PROTOCORE_ENABLE_SSH_ZLIB
    // Compression (RFC 4253 §6.2) changes the payload BEFORE the padding and the encryption, when the s2c stream is
    // active. The compressor keeps state (context takeover). Thus a full send must come after this call, with the same
    // atomicity as the stateful cipher below. The wire buffer has the size SSH_WIRE_CAP. Thus the compressed payload
    // can never overflow out_cap and lose sync.
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), i);
    if (comp_ok)
    {
        // TODO(connection span): the output of the compressor still borrows, and it has no named offset yet.
        embed_word bound = ssh_deflate_bound(payload_len);
        embed_u8 *cbuf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(bound, protocore_plain_owner());
        embed_word clen = 0;
        // Staged inside the guard: as the right operand of `||` this must not run when the
        // allocation above it failed.
        embed_bool comp_failed = (cbuf == EMBED_NULL);
        if (!comp_failed)
        {
            int comp_n =
                Comp.s2c(protocore_ssh_comp_span(), i, out + SSH_WIRE_PAYLOAD_OFF, payload_len, cbuf, bound, &clen);
            comp_failed = (comp_n != 0);
        }
        if (comp_failed)
        {
            protocore_plain_guard()->buf_release(cbuf, protocore_plain_owner());
            return -1;
        }
        if (SSH_WIRE_PAYLOAD_OFF + clen > out_cap)
        {
            protocore_plain_guard()->buf_release(cbuf, protocore_plain_owner());
            return -1;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + SSH_WIRE_PAYLOAD_OFF, .src = cbuf, .bytes = clen);
        protocore_plain_guard()->buf_release(cbuf, protocore_plain_owner());
        payload_len = clen;
    }
#endif

    // The padding block size and base change with the mode. The AEAD modes chacha/gcm, and aes-ETM, do not count the
    // 4-byte length in the block alignment. There, the length is AAD, or clear text. Plain aes-E&M counts it.
    //
    // ```
    //   chacha    : block 8,  base = padding_length + payload
    //   aes GCM   : block 16, base = padding_length + payload   (RFC 5647 sec 7.3)
    //   aes ETM   : block 16, base = padding_length + payload
    //   aes E&M / plaintext : block 16, base = length + padding_length + payload  (compute_padding)
    // ```
    const embed_bool cli = s->is_client; // send direction: client uses c2s, server uses s2c
    const embed_u8 send_cipher = km_send_cipher(km, cli);
    const embed_u8 send_mac_mode = km_send_mac_mode(km, cli);
    embed_bool chacha = dir->enc && send_cipher == SSH_CIPHER_CHACHA20POLY1305;
    embed_bool gcm = dir->enc && send_cipher == SSH_CIPHER_AES256GCM;
    embed_bool etm = dir->enc && send_cipher == SSH_CIPHER_AES256CTR && ssh_mac_is_etm(send_mac_mode);
    embed_word pad_len;
    embed_word tag_len;
    if (chacha)
    {
        embed_word base = 1 + payload_len;
        pad_len = 8 - (base % 8);
        if (pad_len < 4)
        {
            pad_len += 8;
        }
        tag_len = IDEMIP_POLY1305_LEN;
    }
    else if (gcm)
    {
        embed_word base = 1 + payload_len;
        pad_len = 16 - (base % 16);
        if (pad_len < 4)
        {
            pad_len += 16;
        }
        tag_len = IDEMIP_AEAD_TAG_LEN;
    }
    else if (etm)
    {
        embed_word base = 1 + payload_len;
        pad_len = 16 - (base % 16);
        if (pad_len < 4)
        {
            pad_len += 16;
        }
        tag_len = ssh_mac_len(send_mac_mode);
    }
    else
    {
        pad_len = compute_padding(payload_len);
        tag_len = dir->enc ? ssh_mac_len(send_mac_mode) : 0;
    }
    embed_word pkt_len = 1 + payload_len + pad_len; // padding_length + payload + padding
    embed_word wire_len = 4 + pkt_len + tag_len;

    if (wire_len > out_cap)
    {
        return -1;
    }

    // Frame around the payload that is already at out + SSH_WIRE_PAYLOAD_OFF.
    write_u32_be(out, (embed_u32)pkt_len); // packet_length
    out[4] = (embed_u8)pad_len;            // padding_length
    RngV.fill_args.out = out + 5 + payload_len;
    RngV.fill_args.len = pad_len;
    Rng.fill(protocore_rng_span()); // random padding

    if (chacha)
    {
        // Encrypt length (header key) + payload (main key) and append the Poly1305 tag.
        chacha20_poly1305_ssh.seal(s->cipher_work, km_send_chacha(km, cli), s->seq_no_send, out, out, 4u + pkt_len);
        mmgr_buf_zero(s->cipher_work, IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES);
    }
    else if (gcm)
    {
        // aes256-gcm@openssh.com: the length stays in the clear, and it is the additional authenticated data. The tag
        // goes behind the text. A key of 32 octets and a nonce of 12 have no refusal, and out_cap bounds the text.
        embed_u8 *const iv = km_send_aes_iv(km, cli);
        const AeadRecord record = ssh_gcm_record(iv, out, pkt_len);
        (void)aes_gcm.key(s->cipher_work, km_send_aes_key(km, cli), IDEMIP_AES256_KEY_LEN);
        (void)aes_gcm.seal(s->cipher_work, &record, out + 4 + pkt_len);
        mmgr_buf_zero(s->cipher_work, IDEMIP_AES_GCM_WORK_BYTES);
        ssh_gcm_next(iv);
    }
    else if (etm)
    {
        // Encrypt-then-MAC: length stays in clear; encrypt the payload, then MAC over (length||ct).
        ssh_ctr_crypt(s->cipher_work, km_send_aes_key(km, cli), km_send_aes_iv(km, cli), out + 4, pkt_len);
        compute_mac_mode(send_mac_mode, s->mac_work, km_send_mac(km, cli), s->seq_no_send, out, 4 + pkt_len,
                         out + 4 + pkt_len);
    }
    else if (dir->enc)
    {
        // Encrypt-and-MAC: MAC over plaintext (seq || unencrypted packet), then AES-256-CTR.
        embed_u8 mac[64];
        compute_mac_mode(send_mac_mode, s->mac_work, km_send_mac(km, cli), s->seq_no_send, out, 4 + pkt_len, mac);
        ssh_ctr_crypt(s->cipher_work, km_send_aes_key(km, cli), km_send_aes_iv(km, cli), out, 4 + pkt_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4 + pkt_len, .src = mac, .bytes = tag_len);
        mmgr_buf_zero(mac, EMBED_SIZEOF(mac));
    }

    *out_len = wire_len;
    s->seq_no_send++;
    return 0;
}

int ssh_pkt_send(embed_u8 i, const embed_u8 *payload, embed_word payload_len, embed_u8 *out, embed_word *out_len,
                 embed_word out_cap, const SshDir *dir)
{
    if (SSH_WIRE_PAYLOAD_OFF + payload_len > out_cap)
    {
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + SSH_WIRE_PAYLOAD_OFF, .src = payload, .bytes = payload_len);
    return ssh_pkt_send_at(i, out, payload_len, out_len, out_cap, dir);
}

// ---------------------------------------------------------------------------
// Receive
// ---------------------------------------------------------------------------

// Dispatch one decrypted packet payload (message-type byte + data) to @p handler. First decompress it, when the
// client-to-server compression stream is active (RFC 4253 sec 6.2). Compression only runs after NEWKEYS / auth success.
// Thus the pre-auth plaintext path never enters the c2s branch.
// @return 0 on success (handler invoked, or skipped for a flush-only packet), -1 on a malformed
//         compressed stream / decompression overflow (the caller must wipe + disconnect).
// True when message @p type can come now. In the first exchange of a strict connection, only the messages of the
// exchange and a disconnect can come. RFC 4253 sec 12 gives the numbers 20 to 49 to the exchange.
static embed_bool strict_admits(embed_u8 i, embed_u8 type)
{
    const embed_bool of_the_exchange = (embed_bool)(type >= SSH_MSG_KEXINIT && type <= 49u);
    return (embed_bool)(!ssh_sess[i].strict_kex || ssh_sess[i].in.enc || of_the_exchange || type == SSH_MSG_DISCONNECT);
}

static int ssh_dispatch_payload(embed_u8 i, const embed_u8 *payload, embed_word payload_len, ssh_msg_handler_t handler)
{
    // RFC 4253 sec 6: a payload starts with its message number. With no payload, the next octet is padding.
    if (payload_len < 1 || !strict_admits(i, payload[0]))
    {
        return -1;
    }
#if PROTOCORE_ENABLE_SSH_ZLIB
    if (Comp.c2s_active(protocore_ssh_comp_span(), i))
    {
        embed_u8 *text = EMBED_NULL;
        embed_word text_len = 0;
        if (Comp.c2s(protocore_ssh_comp_span(), i, payload, payload_len, &text, &text_len) != 0)
        {
            return -1; // malformed stream, or a payload that decompresses beyond the uncompressed limit
        }
        // A packet with only flush bits has no message. The code consumes it and moves on.
        if (text_len != 0)
        {
            handler(i, text[0], text, text_len);
            mmgr_buf_zero(text, text_len);
        }
        return 0;
    }
#endif
    handler(i, payload[0], payload, payload_len);
    return 0;
}

// ---------------------------------------------------------------------------
// Long messages
// ---------------------------------------------------------------------------

// The short form of a request with a name and a want_reply flag. The name starts at @p at. The short form has the same
// fields up to the name, then no name, and the flag. No request has an empty name. Thus this end refuses it, and
// answers where the peer asked for an answer. Zero for a name that is longer than PROTOCORE_SSH_NAME_MAX.
static embed_word short_request(embed_u8 *out, const embed_u8 *msg, embed_word have, embed_word at)
{
    const embed_u32 name_len = at + 4u <= have ? read_u32_be(msg + at) : PROTOCORE_SSH_NAME_MAX + 1u;
    if (name_len > PROTOCORE_SSH_NAME_MAX || at + 4u + name_len >= have)
    {
        return 0u;
    }
    const embed_u8 want_reply = msg[at + 4u + name_len];
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = out, .src = msg, .bytes = at);
    write_u32_be(out + at, 0u);
    out[at + 4u] = want_reply;
    return at + 5u;
}

embed_bool protocore_ssh_short_form(embed_u8 *out, const embed_u8 *msg, embed_word have, embed_word *out_len)
{
    // A login with the method "none" (RFC 4252 sec 5.2): no user, the service ssh-connection, and the method
    static const embed_u8 NO_LOGIN[] = {SSH_MSG_USERAUTH_REQUEST,
                                        0u,
                                        0u,
                                        0u,
                                        0u,
                                        0u,
                                        0u,
                                        0u,
                                        14u,
                                        's',
                                        's',
                                        'h',
                                        '-',
                                        'c',
                                        'o',
                                        'n',
                                        'n',
                                        'e',
                                        'c',
                                        't',
                                        'i',
                                        'o',
                                        'n',
                                        0u,
                                        0u,
                                        0u,
                                        4u,
                                        'n',
                                        'o',
                                        'n',
                                        'e'};
    switch (msg[0])
    {
    case SSH_MSG_GLOBAL_REQUEST:
        *out_len = short_request(out, msg, have, 1u);
        return (embed_bool)(*out_len != 0u);
    case SSH_MSG_CHANNEL_REQUEST:
        *out_len = short_request(out, msg, have, 5u);
        return (embed_bool)(*out_len != 0u);
    case SSH_MSG_CHANNEL_OPEN: {
        // No type, then the channel, the window and the packet size of the peer. This end has no channel of that type.
        const embed_u32 type_len = have >= 5u ? read_u32_be(msg + 1) : PROTOCORE_SSH_NAME_MAX + 1u;
        if (type_len > PROTOCORE_SSH_NAME_MAX || 5u + type_len + 12u > have)
        {
            return EMBED_FALSE;
        }
        out[0] = SSH_MSG_CHANNEL_OPEN;
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = out + 5, .src = msg + 5u + type_len, .bytes = 12u);
        write_u32_be(out + 1, 0u);
        *out_len = 17u;
        return EMBED_TRUE;
    }
    case SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
        // The two channels, the window and the packet size. RFC 4254 sec 5.1 puts data of the channel type after them,
        // and no channel type of this end has such data.
        if (have < 17u)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = out, .src = msg, .bytes = 17u);
        *out_len = 17u;
        return EMBED_TRUE;
    case SSH_MSG_CHANNEL_OPEN_FAILURE:
        // The channel and the reason, with no text
        if (have < 9u)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = out, .src = msg, .bytes = 9u);
        write_u32_be(out + 9, 0u);
        write_u32_be(out + 13, 0u);
        *out_len = 17u;
        return EMBED_TRUE;
    case SSH_MSG_USERAUTH_REQUEST:
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = NO_LOGIN, .bytes = EMBED_SIZEOF(NO_LOGIN));
        *out_len = EMBED_SIZEOF(NO_LOGIN);
        return EMBED_TRUE;
    case SSH_MSG_SERVICE_REQUEST:
    case SSH_MSG_USERAUTH_INFO_RESPONSE:
        // No name of a service, and no response: this end has no service with a name that long
        out[0] = msg[0];
        write_u32_be(out + 1, 0u);
        *out_len = 5u;
        return EMBED_TRUE;
    case SSH_MSG_IGNORE:
    case SSH_MSG_DEBUG:
    case SSH_MSG_UNIMPLEMENTED:
    case SSH_MSG_DISCONNECT:
    case SSH_MSG_EXT_INFO:
    case SSH_MSG_USERAUTH_BANNER:
    case SSH_MSG_USERAUTH_FAILURE:
    case SSH_MSG_REQUEST_SUCCESS:
    case SSH_MSG_REQUEST_FAILURE:
        out[0] = msg[0];
        *out_len = 1u;
        return EMBED_TRUE;
    case SSH_MSG_SERVICE_ACCEPT:
    case SSH_MSG_NEWKEYS:
    case SSH_MSG_KEXDH_INIT:
    case SSH_MSG_KEXDH_REPLY:
    case SSH_MSG_USERAUTH_SUCCESS:
    case SSH_MSG_CHANNEL_WINDOW_ADJUST:
    case SSH_MSG_CHANNEL_DATA:
    case SSH_MSG_CHANNEL_EXTENDED_DATA:
    case SSH_MSG_CHANNEL_EOF:
    case SSH_MSG_CHANNEL_CLOSE:
    case SSH_MSG_CHANNEL_SUCCESS:
    case SSH_MSG_CHANNEL_FAILURE:
        // Each field of these has a fixed length, or the packet size that this end gave bounds them
        return EMBED_FALSE;
    default:
        // RFC 4253 sec 11.4: an unknown number gets an UNIMPLEMENTED
        out[0] = msg[0];
        *out_len = 1u;
        return EMBED_TRUE;
    }
}

// Extract one packet from the head of the RX buffer, and dispatch it to @p handler. Every cipher path returns the same
// tri-state. Thus the extract loop of ssh_pkt_recv can stay flat. 1 = one packet used (continue). 0 = not complete
// (need more bytes, stop). -1 = fatal: the paths that need it already wiped the buffer, and the caller must disconnect.
// One function for each cipher mode keeps each within the budget of depth and cognitive complexity.

// A packet that ends the connection: wipe the region. The caller closes the connection.
static int ssh_recv_refuse(SshPacketState *s)
{
    mmgr_buf_zero(s->rx_buf, s->rx_len);
    s->rx_len = 0;
#if PROTOCORE_SSH_LONG_PACKETS
    if (s->lp.on)
    {
        s->lp.on = EMBED_FALSE;
        mmgr_buf_zero(s->crypto_work, PROTOCORE_SSH_CRYPTO_WORK);
    }
#endif
    return -1;
}

// The protection of the packets of a direction.
EMBED_ENUM_BYTE(SshRecvMode, SSH_RECV_PLAIN, SSH_RECV_CHACHAPOLY, SSH_RECV_AESGCM, SSH_RECV_CTR_ETM,
                SSH_RECV_CTR_EMAC, );

static SshRecvMode recv_mode(const SshPacketState *s, const SshKeyMat *km, const SshDir *dir)
{
    if (!dir->enc)
    {
        return SSH_RECV_PLAIN;
    }
    switch (km_recv_cipher(km, s->is_client))
    {
    case SSH_CIPHER_CHACHA20POLY1305:
        return SSH_RECV_CHACHAPOLY;
    case SSH_CIPHER_AES256GCM:
        return SSH_RECV_AESGCM;
    default:
        return ssh_mac_is_etm(km_recv_mac_mode(km, s->is_client)) ? SSH_RECV_CTR_ETM : SSH_RECV_CTR_EMAC;
    }
}

#if PROTOCORE_SSH_LONG_PACKETS
EMBED_STATIC_ASSERT(SSH_RX_ASM_CAP >= PROTOCORE_SSH_LONG_HEAD + 768u,
                    "a long packet must have a payload past its head, after the largest padding and the largest MAC");
EMBED_STATIC_ASSERT(SSH_CIPHER_WORK_LEN >= IDEMIP_CHACHA20_WORK_BYTES + IDEMIP_CHACHA20_NONCE64_LEN,
                    "cipher_work must hold the cipher of a packet that passes in parts, and its nonce");

// The state of the MAC of a long packet is in crypto_work. The two sizes have the same three steps.
static void long_mac_take(SshPacketState *s, embed_u8 mac_mode, const embed_u8 *data, embed_word len)
{
    if (ssh_mac_len(mac_mode) == 64u)
    {
        sha512.take(s->crypto_work, data, len);
        return;
    }
    sha256.take(s->crypto_work, data, len);
}

static void long_mac_begin(SshPacketState *s, embed_u8 mac_mode, const embed_u8 *key)
{
    if (ssh_mac_len(mac_mode) == 64u)
    {
        sha512.hmac_begin(s->crypto_work, key, 64u);
    }
    else
    {
        sha256.hmac_begin(s->crypto_work, key, 32u);
    }
    write_u32_be(s->cipher_work, s->seq_no_recv);
    long_mac_take(s, mac_mode, s->cipher_work, 4u);
}

// True when the packet has the MAC at @p mac. cipher_work receives the computed one.
static embed_bool long_mac_matches(SshPacketState *s, embed_u8 mac_mode, const embed_u8 *mac)
{
    if (ssh_mac_len(mac_mode) == 64u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->cipher_work, .src = sha512.hmac_finish(s->crypto_work),
                   .bytes = IDEMIP_SHA512_LEN);
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->cipher_work, .src = sha256.hmac_finish(s->crypto_work),
                   .bytes = IDEMIP_SHA256_LEN);
    }
    return span.eq(s->cipher_work, mac, ssh_mac_len(mac_mode));
}

// The octets of the tag or of the MAC behind the packets of @p mode.
static embed_word recv_tag_len(SshRecvMode mode, const SshPacketState *s, const SshKeyMat *km)
{
    switch (mode)
    {
    case SSH_RECV_PLAIN:
        return 0u;
    case SSH_RECV_CHACHAPOLY:
        return IDEMIP_POLY1305_LEN;
    case SSH_RECV_AESGCM:
        return IDEMIP_AEAD_TAG_LEN;
    default:
        return ssh_mac_len(km_recv_mac_mode(km, s->is_client));
    }
}

// Start a packet that is larger than the region. The region has its first octets, the length field in front. Each mode
// but encrypt-and-MAC reads the length apart from the encrypted part, and the field goes out of the region here.
static int ssh_long_begin(SshPacketState *s, SshKeyMat *km, SshRecvMode mode, embed_u32 pkt_len)
{
    const embed_u8 mac_mode = km_recv_mac_mode(km, s->is_client);
    s->lp = (SshLongPacket){.on = EMBED_TRUE, .pkt_len = pkt_len, .left = pkt_len};
    switch (mode)
    {
    case SSH_RECV_PLAIN:
        break;
    case SSH_RECV_CHACHAPOLY:
        chacha20_poly1305_ssh.begin(s->crypto_work, km_recv_chacha(km, s->is_client), s->seq_no_recv, s->rx_buf);
        break;
    case SSH_RECV_AESGCM: {
        // A key of 32 octets and a nonce of 12 have no refusal
        const AeadRecord record = ssh_gcm_record(km_recv_aes_iv(km, s->is_client), s->rx_buf, pkt_len);
        (void)aes_gcm.key(s->crypto_work, km_recv_aes_key(km, s->is_client), IDEMIP_AES256_KEY_LEN);
        (void)aes_gcm_parts.begin(s->crypto_work, &record);
        break;
    }
    case SSH_RECV_CTR_ETM:
        long_mac_begin(s, mac_mode, km_recv_mac(km, s->is_client));
        long_mac_take(s, mac_mode, s->rx_buf, 4u);
        break;
    default:
        long_mac_begin(s, mac_mode, km_recv_mac(km, s->is_client));
        s->lp.left += 4u;
        return 1;
    }
    s->rx_len -= 4u;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + 4, .bytes = s->rx_len);
    return 1;
}

// The key stream of chacha20-poly1305@openssh.com over the @p len octets at @p part, which start @p done octets behind
// the length field. The text starts at the block 1, and each part but the last has whole blocks.
static void long_chacha_crypt(SshPacketState *s, const embed_u8 *key, embed_u32 done, embed_u8 *part, embed_u32 len)
{
    embed_u8 *const nonce = s->cipher_work + IDEMIP_CHACHA20_WORK_BYTES;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = nonce, .val = s->seq_no_recv, .width = MMGR_ENDIAN_64);
    (void)chacha20.key(s->cipher_work, key, nonce, IDEMIP_CHACHA20_NONCE64_LEN);
    (void)chacha20.crypt(s->cipher_work, 1u + (done / IDEMIP_CHACHA20_BLOCK), part, part, len);
    mmgr_buf_zero(s->cipher_work, IDEMIP_CHACHA20_WORK_BYTES);
}

// The key stream of aes256-gcm@openssh.com over the @p len octets at @p part, which start @p done octets behind the
// length field. SP 800-38D sec 7.2 step 4: the text starts at the counter 2.
static void long_gcm_crypt(SshPacketState *s, const embed_u8 *key, const embed_u8 *iv, embed_u32 done, embed_u8 *part,
                           embed_u32 len)
{
    embed_u8 *const counter = s->cipher_work + IDEMIP_AES_CTR_WORK_BYTES;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = counter, .src = iv, .bytes = IDEMIP_AEAD_NONCE_LEN);
    write_u32_be(counter + IDEMIP_AEAD_NONCE_LEN, 2u + (done / IDEMIP_AES_BLOCK));
    (void)aes_ctr.key(s->cipher_work, key, IDEMIP_AES256_KEY_LEN);
    (void)aes_ctr.crypt(s->cipher_work, counter, 4u, part, part, len);
    mmgr_buf_zero(s->cipher_work, IDEMIP_AES_CTR_WORK_BYTES);
}

// Give the @p len octets at @p part to the MAC, and decrypt them in place. The plaintext stays in the transport up to
// the end of the packet. The handler gets a message only after the MAC of the packet matched.
static void ssh_long_decrypt(SshPacketState *s, SshKeyMat *km, SshRecvMode mode, embed_u8 *part, embed_u32 len)
{
    const embed_u8 mac_mode = km_recv_mac_mode(km, s->is_client);
    const embed_u32 done = s->lp.pkt_len - s->lp.left; // the length field is not in the count
    switch (mode)
    {
    case SSH_RECV_PLAIN:
        return;
    case SSH_RECV_CHACHAPOLY:
        // A take that has no place ends the packet, and the check of its tag then fails
        (void)chacha20_poly1305_ssh.take(s->crypto_work, part, len);
        long_chacha_crypt(s, km_recv_chacha(km, s->is_client), done, part, len);
        return;
    case SSH_RECV_AESGCM:
        (void)aes_gcm_parts.take(s->crypto_work, part, len);
        long_gcm_crypt(s, km_recv_aes_key(km, s->is_client), km_recv_aes_iv(km, s->is_client), done, part, len);
        return;
    default:
        break;
    }
    if (mode == SSH_RECV_CTR_ETM)
    {
        long_mac_take(s, mac_mode, part, len);
    }
    ssh_ctr_crypt(s->cipher_work, km_recv_aes_key(km, s->is_client), km_recv_aes_iv(km, s->is_client), part, len);
    if (mode == SSH_RECV_CTR_EMAC)
    {
        long_mac_take(s, mac_mode, part, len);
    }
}

// True when the packet has the tag at @p tag.
static embed_bool ssh_long_verify(SshPacketState *s, SshKeyMat *km, SshRecvMode mode, const embed_u8 *tag)
{
    switch (mode)
    {
    case SSH_RECV_PLAIN:
        return EMBED_TRUE;
    case SSH_RECV_CHACHAPOLY:
        return chacha20_poly1305_ssh.check(s->crypto_work, tag);
    case SSH_RECV_AESGCM:
        if (!aes_gcm_parts.check(s->crypto_work, tag))
        {
            return EMBED_FALSE;
        }
        ssh_gcm_next(km_recv_aes_iv(km, s->is_client));
        return EMBED_TRUE;
    default:
        return long_mac_matches(s, km_recv_mac_mode(km, s->is_client), tag);
    }
}

// Take the @p len octets of plaintext at @p part, which start with the padding length or go on after it. The reader of
// the KEXINIT gets the payload of that message as it passes.
static void ssh_long_payload(embed_u8 i, SshPacketState *s, const embed_u8 *part, embed_u32 len)
{
    SshLongPacket *const lp = &s->lp;
    const embed_u32 from = lp->at;
    if (from == 0u)
    {
        // The first part has the padding length and the message number. The packet is longer than each padding.
        lp->payload = lp->pkt_len - 1u - part[0];
        lp->type = part[1];
        if (lp->type == SSH_MSG_KEXINIT)
        {
            kexinit_begin(i, lp->payload);
        }
    }
    lp->at += len;
    const embed_u32 first = from == 0u ? 1u : from;
    const embed_u32 end = lp->at < lp->payload + 1u ? lp->at : lp->payload + 1u;
    if (lp->type == SSH_MSG_KEXINIT && end > first)
    {
        kexinit_take(i, part + (first - from), end - first);
    }
}

// The packet is complete, and its MAC matched. Give its message to @p handler: a KEXINIT with no payload, because the
// reader has it, and each other message in its short form. Returns as ssh_recv_finish does.
static int ssh_long_finish(embed_u8 i, SshPacketState *s, embed_word tag_len, ssh_msg_handler_t handler)
{
    const SshLongPacket lp = s->lp;
    if (s->seq_no_recv >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        return ssh_recv_refuse(s);
    }
    s->seq_no_recv++;
    // RFC 4253 sec 6: a packet has at least 4 octets of padding
    if (s->rx_buf[0] < 4u)
    {
        return ssh_recv_refuse(s);
    }
    if (lp.type == SSH_MSG_KEXINIT)
    {
        handler(i, SSH_MSG_KEXINIT, EMBED_NULL, lp.payload);
    }
    else
    {
        embed_word len = 0u;
        // In the first exchange, the strict key exchange permits only the messages of the exchange
        if (!strict_admits(i, lp.type) || !protocore_ssh_short_form(s->rx_buf + 1, s->rx_buf + 1, lp.head - 1u, &len))
        {
            return ssh_recv_refuse(s);
        }
        handler(i, s->rx_buf[1], s->rx_buf + 1, len);
    }
    s->lp.on = EMBED_FALSE;
    mmgr_buf_zero(s->crypto_work, PROTOCORE_SSH_CRYPTO_WORK);
    // Drop the head and the tag, then wipe the plaintext that the move left behind
    const embed_word used = lp.head + tag_len;
    const embed_word left = s->rx_len - used;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + used, .bytes = left);
    mmgr_buf_zero(s->rx_buf + left, used);
    s->rx_len = left;
    return 1;
}

// Take what arrived of the packet that passes in parts. Returns as each path below does.
static int ssh_recv_long(embed_u8 i, SshPacketState *s, SshKeyMat *km, SshRecvMode mode, ssh_msg_handler_t handler)
{
    SshLongPacket *const lp = &s->lp;
    embed_u8 *part = s->rx_buf + lp->head;
    const embed_word have = s->rx_len - lp->head;
    if (lp->left == 0u)
    {
        const embed_word tag_len = recv_tag_len(mode, s, km);
        if (have < tag_len)
        {
            return 0;
        }
        return ssh_long_verify(s, km, mode, part) ? ssh_long_finish(i, s, tag_len, handler) : ssh_recv_refuse(s);
    }
    // Each part but the last is a whole count of 64 octets, which is a whole count of blocks in each cipher. Explicit
    // cast narrows a count that the region bounds.
    const embed_u32 len = have < lp->left ? (embed_u32)have & ~63u : lp->left;
    if (len == 0u)
    {
        return 0;
    }
    ssh_long_decrypt(s, km, mode, part, len);
    lp->left -= len;
    // Encrypt-and-MAC has the length field in the encrypted part, in front of the padding length
    const embed_u32 skip = (mode == SSH_RECV_CTR_EMAC && lp->at == 0u) ? 4u : 0u;
    const embed_u32 text = len - skip;
    ssh_long_payload(i, s, part + skip, text);
    // The head of the message stays. Move the octets that did not pass yet behind it, and wipe the rest.
    const embed_word keep = PROTOCORE_SSH_LONG_HEAD - lp->head < text ? PROTOCORE_SSH_LONG_HEAD - lp->head : text;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = part, .src = part + skip, .bytes = keep);
    lp->head += keep;
    const embed_word rest = have - len;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf + lp->head, .src = part + len, .bytes = rest);
    mmgr_buf_zero(s->rx_buf + lp->head + rest, s->rx_len - lp->head - rest);
    s->rx_len = lp->head + rest;
    return 1;
}

#endif

// The last part of each path that decrypts in place. rx_buf + 4 = padding_length || payload || padding, in plaintext.
// It counts the packet, dispatches its payload, and drops its @p wire_need octets from the region.
static int ssh_recv_finish(embed_u8 i, SshPacketState *s, embed_u32 pkt_len, embed_word wire_need,
                           ssh_msg_handler_t handler)
{
    if (s->seq_no_recv >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        return ssh_recv_refuse(s);
    }
    s->seq_no_recv++;

    // RFC 4253 sec 6: a packet has at least 4 octets of padding, and the padding is not longer than the packet.
    const embed_u8 pad_len = s->rx_buf[4];
    if (pad_len < 4 || pad_len >= pkt_len ||
        ssh_dispatch_payload(i, s->rx_buf + 5, pkt_len - 1u - pad_len, handler) < 0)
    {
        return ssh_recv_refuse(s);
    }

    // Drop the packet, then wipe the plaintext that the move left behind.
    const embed_word left = s->rx_len - wire_need;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + wire_need, .bytes = left);
    mmgr_buf_zero(s->rx_buf + left, wire_need);
    s->rx_len = left;
    return 1;
}

static int ssh_recv_chachapoly(embed_u8 i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    // chacha20-poly1305@openssh.com. The sequence number is the key. Thus the decrypt of the length has no state, and
    // can repeat. It needs no cipher-state peek/restore.
    const embed_u8 *rk = km_recv_chacha(km, s->is_client); // recv: client s2c, server c2s
    const embed_u32 pkt_len = chacha20_poly1305_ssh.length(s->cipher_work, rk, s->seq_no_recv, s->rx_buf);
    mmgr_buf_zero(s->cipher_work, IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES);
    // RFC 4253 sec 6.1: a packet has 35000 bytes at most, with its length and its tag.
    if (pkt_len < 1 || pkt_len > PROTOCORE_SSH_PACKET_LIMIT - 4 - IDEMIP_POLY1305_LEN)
    {
        return ssh_recv_refuse(s);
    }
    embed_word wire_need = 4 + pkt_len + IDEMIP_POLY1305_LEN;
#if PROTOCORE_SSH_LONG_PACKETS
    if (wire_need > SSH_RX_ASM_CAP)
    {
        return ssh_long_begin(s, km, SSH_RECV_CHACHAPOLY, pkt_len);
    }
#endif
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet
    }

    // Verify the Poly1305 tag over the ciphertext, then decrypt in place. The check of the tag comes before the write
    // of a single byte. Thus a failure leaves the ciphertext as it is, and no plaintext.
    const embed_bool good =
        chacha20_poly1305_ssh.open(s->cipher_work, rk, s->seq_no_recv, s->rx_buf, s->rx_buf, 4u + pkt_len);
    mmgr_buf_zero(s->cipher_work, IDEMIP_CHACHA20_POLY1305_SSH_WORK_BYTES);
    if (!good)
    {
        return ssh_recv_refuse(s); // caller must close connection
    }

    return ssh_recv_finish(i, s, pkt_len, wire_need, handler);
}

static int ssh_recv_aesgcm(embed_u8 i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    // aes256-gcm@openssh.com (RFC 5647). The 4-byte packet_length goes in the clear, and is the additional
    // authenticated data of the AEAD. The step verifies the 16-byte GCM tag over (length || ciphertext) BEFORE it makes
    // any plaintext.
    embed_u32 pkt_len = read_u32_be(s->rx_buf);
    // The encrypted part (pkt_len) must be a positive whole number of AES blocks. RFC 4253 sec 6.1: a packet has 35000
    // bytes at most, with its length and its tag.
    if (pkt_len < 1 || pkt_len > PROTOCORE_SSH_PACKET_LIMIT - 4 - IDEMIP_AEAD_TAG_LEN || (pkt_len % 16) != 0)
    {
        return ssh_recv_refuse(s);
    }
    embed_word wire_need = 4 + pkt_len + IDEMIP_AEAD_TAG_LEN;
#if PROTOCORE_SSH_LONG_PACKETS
    if (wire_need > SSH_RX_ASM_CAP)
    {
        return ssh_long_begin(s, km, SSH_RECV_AESGCM, pkt_len);
    }
#endif
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet
    }

    // Verify the GCM tag over (length || ciphertext), then decrypt in place. The check of the tag comes before the
    // write of a single byte. Thus a failure gives no plaintext.
    embed_u8 *const iv = km_recv_aes_iv(km, s->is_client);
    const AeadRecord record = ssh_gcm_record(iv, s->rx_buf, pkt_len);
    (void)aes_gcm.key(s->cipher_work, km_recv_aes_key(km, s->is_client), IDEMIP_AES256_KEY_LEN);
    const embed_bool good = aes_gcm.open(s->cipher_work, &record, s->rx_buf + 4 + pkt_len);
    mmgr_buf_zero(s->cipher_work, IDEMIP_AES_GCM_WORK_BYTES);
    if (!good)
    {
        return ssh_recv_refuse(s); // caller must close connection
    }
    // Tag verified: advance the RFC 5647 invocation counter (recv success).
    ssh_gcm_next(iv);

    return ssh_recv_finish(i, s, pkt_len, wire_need, handler);
}

static int ssh_recv_ctr_etm(embed_u8 i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    // aes256-ctr + encrypt-then-MAC. The 4-byte packet_length goes in the clear. The step verifies the MAC over
    // (length || ciphertext) BEFORE it decrypts anything.
    embed_u32 pkt_len = read_u32_be(s->rx_buf);
    const embed_u8 recv_mac_mode = km_recv_mac_mode(km, s->is_client);
    embed_word mac_tag = ssh_mac_len(recv_mac_mode);
    // The encrypted part (pkt_len) must be a positive whole number of AES blocks. RFC 4253 sec 6.1: a packet has 35000
    // bytes at most, with its length and its mac.
    if (pkt_len < 1 || pkt_len > PROTOCORE_SSH_PACKET_LIMIT - 4 - mac_tag || (pkt_len % 16) != 0)
    {
        return ssh_recv_refuse(s);
    }
    embed_word wire_need = 4 + pkt_len + mac_tag;
#if PROTOCORE_SSH_LONG_PACKETS
    if (wire_need > SSH_RX_ASM_CAP)
    {
        return ssh_long_begin(s, km, SSH_RECV_CTR_ETM, pkt_len);
    }
#endif
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet
    }

    embed_u8 expected_mac[64];
    compute_mac_mode(recv_mac_mode, s->mac_work, km_recv_mac(km, s->is_client), s->seq_no_recv, s->rx_buf, 4 + pkt_len,
                     expected_mac);
    if (!span.eq(expected_mac, s->rx_buf + 4 + pkt_len, mac_tag))
    {
        mmgr_buf_zero(expected_mac, EMBED_SIZEOF(expected_mac));
        return ssh_recv_refuse(s); // caller must close connection
    }
    mmgr_buf_zero(expected_mac, EMBED_SIZEOF(expected_mac));

    // MAC verified -> decrypt in place (advances c2s_ctx by exactly pkt_len/16 blocks). The MAC covered length ||
    // ciphertext. Thus nothing needs the ciphertext now, and the step unwraps the packet in its place.
    ssh_ctr_crypt(s->cipher_work, km_recv_aes_key(km, s->is_client), km_recv_aes_iv(km, s->is_client), s->rx_buf + 4,
                  pkt_len);

    return ssh_recv_finish(i, s, pkt_len, wire_need, handler);
}

static int ssh_recv_ctr_emac(embed_u8 i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    // aes256-ctr + encrypt-and-MAC. We need the first cipher block (16 bytes) for the length.
    if (s->rx_len < 16)
    {
        return 0; // wait for more data
    }

    // --- Peek packet_length, and do NOT move the cipher forward --- Decrypt only the 4-byte length prefix against the
    // current counter block. The counter stays the same, and no cipher state touches the stack. All work memory stays
    // in the shared crypto scratch.
    const embed_u8 *rk = km_recv_aes_key(km, s->is_client); // recv: client s2c, server c2s
    embed_u8 *rctr = km_recv_aes_iv(km, s->is_client);
    const embed_u32 pkt_len = ssh_ctr_length(s->cipher_work, rk, rctr, s->rx_buf);

    // Validate length. The encrypted portion (4 + pkt_len) must be a
    // whole number of AES blocks (RFC 4253 §6 padding guarantees this).
    // Explicit cast widens the length before the sum
    const embed_word enc_len = 4u + (embed_word)pkt_len;
    const embed_u8 recv_mac_mode = km_recv_mac_mode(km, s->is_client);
    embed_word mac_tag = ssh_mac_len(recv_mac_mode);
    // RFC 4253 sec 6.1: a packet has 35000 bytes at most, with its length and its mac. The encrypted part must be a
    // whole number of AES blocks. The bound is on pkt_len, because 4 + pkt_len can wrap where embed_word has 32 bits.
    if (pkt_len < 1 || pkt_len > PROTOCORE_SSH_PACKET_LIMIT - 4 - mac_tag || (enc_len % 16) != 0)
    {
        return ssh_recv_refuse(s);
    }

    embed_word wire_need = enc_len + mac_tag;
#if PROTOCORE_SSH_LONG_PACKETS
    if (wire_need > SSH_RX_ASM_CAP)
    {
        return ssh_long_begin(s, km, SSH_RECV_CTR_EMAC, pkt_len);
    }
#endif
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet; cipher state already restored
    }

    // Full packet present. Decrypt EXACTLY the encrypted portion in place, which advances the recv counter by exactly
    // enc_len/16 blocks and leaves it aligned on the next packet boundary. The mac goes in the clear, past enc_len.
    // Thus the decrypt here does not change it.
    const embed_u8 *rx_mac = s->rx_buf + enc_len;
    ssh_ctr_crypt(s->cipher_work, rk, rctr, s->rx_buf, enc_len);

    // Verify MAC over seq_no || plaintext(rx_buf[0..enc_len)).
    embed_u8 expected_mac[64];
    compute_mac_mode(recv_mac_mode, s->mac_work, km_recv_mac(km, s->is_client), s->seq_no_recv, s->rx_buf, enc_len,
                     expected_mac);

    if (!span.eq(expected_mac, rx_mac, mac_tag))
    {
        // MAC failure: zero everything and disconnect.
        mmgr_buf_zero(expected_mac, EMBED_SIZEOF(expected_mac));
        return ssh_recv_refuse(s); // caller must close connection
    }
    mmgr_buf_zero(expected_mac, EMBED_SIZEOF(expected_mac));

    return ssh_recv_finish(i, s, pkt_len, wire_need, handler);
}

static int ssh_recv_plain(embed_u8 i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    (void)km; // no keys before NEWKEYS
    // Unencrypted path (during initial handshake / before NEWKEYS).
    embed_u32 pkt_len = read_u32_be(s->rx_buf);
    // RFC 4253 sec 6.1: a packet has 35000 bytes at most, with its length.
    if (pkt_len < 1 || pkt_len > PROTOCORE_SSH_PACKET_LIMIT - 4)
    {
        return ssh_recv_refuse(s);
    }
    embed_word wire_need = 4 + pkt_len; // no MAC before NEWKEYS
#if PROTOCORE_SSH_LONG_PACKETS
    if (wire_need > SSH_RX_ASM_CAP)
    {
        return ssh_long_begin(s, km, SSH_RECV_PLAIN, pkt_len);
    }
#endif
    if (s->rx_len < wire_need)
    {
        return 0;
    }

    return ssh_recv_finish(i, s, pkt_len, wire_need, handler);
}

int ssh_pkt_recv(embed_u8 i, const embed_u8 *data, embed_word len, ssh_msg_handler_t handler, const SshDir *dir)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    SshPacketState *s = &ssh_pkt[i];
    ssh_pkt_slot_storage(s);

    // Use the input in steps. Append as much as fits the (single-packet) receive buffer, extract every complete
    // packet to drain it, then append more. Thus one TCP read with several pipelined packets goes through. The
    // step does not reject it when the read is larger than the region. An example is a large SFTP write in
    // back-to-back CHANNEL_DATA messages.
    int r = 0;
    while (len > 0 && r >= 0)
    {
        // The extraction below leaves room, or it ends the connection. Thus each step takes one byte or more.
        const embed_word space = ssh_pkt_room(i);
        const embed_word take = len < space ? len : space;
        (void)ssh_pkt_append(i, data, take);
        data += take;
        len -= take;
        do
        {
            r = ssh_pkt_next(i, handler, dir);
        } while (r > 0);
    }
    return r;
}

embed_word ssh_pkt_room(embed_u8 i)
{
    return SSH_RX_ASM_CAP - ssh_pkt[i].rx_len;
}

embed_bool ssh_pkt_append(embed_u8 i, const embed_u8 *data, embed_word len)
{
    if (i >= MAX_SSH_CONNS || len > ssh_pkt_room(i))
    {
        return EMBED_FALSE;
    }
    SshPacketState *const s = &ssh_pkt[i];
    ssh_pkt_slot_storage(s);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->rx_buf + s->rx_len, .src = data, .bytes = len);
    s->rx_len += len;
    return EMBED_TRUE;
}

int ssh_pkt_next(embed_u8 i, ssh_msg_handler_t handler, const SshDir *dir)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    SshPacketState *const s = &ssh_pkt[i];
    // A NEWKEYS moves the epoch of the direction (RFC 4253 sec 7.3), and the packet after it takes the new keys. Thus
    // each packet reads the keys of the epoch it arrives in.
    SshKeyMat *km = &ssh_keys[i][dir->epoch];
    const SshRecvMode mode = recv_mode(s, km, dir);
#if PROTOCORE_SSH_LONG_PACKETS
    if (s->lp.on)
    {
        return ssh_recv_long(i, s, km, mode, handler);
    }
#endif
    if (s->rx_len < 4u)
    {
        return 0;
    }
    switch (mode)
    {
    case SSH_RECV_CHACHAPOLY:
        return ssh_recv_chachapoly(i, s, km, handler);
    case SSH_RECV_AESGCM:
        return ssh_recv_aesgcm(i, s, km, handler);
    case SSH_RECV_CTR_ETM:
        return ssh_recv_ctr_etm(i, s, km, handler);
    case SSH_RECV_CTR_EMAC:
        return ssh_recv_ctr_emac(i, s, km, handler);
    default:
        return ssh_recv_plain(i, s, km, handler);
    }
}

// ---------------------------------------------------------------------------
// Disconnect
// ---------------------------------------------------------------------------

int ssh_pkt_disconnect(embed_u8 i, embed_u32 reason_code, embed_u8 *out, embed_word *out_len, embed_word out_cap,
                       const SshDir *dir)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }

    // Write the SSH_MSG_DISCONNECT payload (RFC 4253 §11.1) in place, after the packet head:
    //
    // ```
    //   byte    SSH_MSG_DISCONNECT
    //   uint32  reason code
    //   string  description (empty)
    //   string  language tag (empty)
    // ```
    int rc = -1;
    if (out != EMBED_NULL && out_cap > SSH_WIRE_PAYLOAD_OFF)
    {
        mmgr_span w =
            EMBED_CALL(spat.from, SpatiumCfg, .buf = out + SSH_WIRE_PAYLOAD_OFF, .cap = out_cap - SSH_WIRE_PAYLOAD_OFF);
        EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_DISCONNECT);
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = reason_code, .bytes = 4);
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = 0, .bytes = 4); // empty description
        EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = 0, .bytes = 4); // empty language
        if (EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
        {
            rc = ssh_pkt_send_at(i, out, w.pos, out_len, out_cap, dir);
        }
    }

    // Zero packet state and key material regardless of send success.
    ssh_pkt_init(i);
    ssh_keymat_wipe(i);
    ssh_dh_wipe(i);

    return rc;
}

// ---------------------------------------------------------------------------
// RFC 4253 sec 10 - what a service above this layer may read
// ---------------------------------------------------------------------------

// sec 7.2: the exchange hash H of the first key exchange is also the session identifier. Later exchanges calculate H
// again, and do not change this. Thus the identifier a service bound to stays bound.
void ssh_session_id_latch(embed_u8 i, const embed_u8 *h, embed_word h_len)
{
    if (i >= MAX_SSH_CONNS || h == EMBED_NULL || h_len == 0 || h_len > SSH_KEXHASH_MAX_LEN)
    {
        return;
    }
    SshSession *s = &ssh_sess[i];
    if (s->have_session_id || s->session_id == EMBED_NULL)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->session_id, .src = h, .bytes = h_len);
    s->session_id_len = (embed_u8)h_len;
    s->have_session_id = EMBED_TRUE;
}

const embed_u8 *ssh_session_id(embed_u8 i, embed_word *len)
{
    if (i >= MAX_SSH_CONNS || len == EMBED_NULL || !ssh_sess[i].have_session_id)
    {
        return EMBED_NULL;
    }
    *len = ssh_sess[i].session_id_len;
    return ssh_sess[i].session_id;
}

// ---------------------------------------------------------------------------
// RFC 4253 sec 11.4 - Reserved Messages
// ---------------------------------------------------------------------------

// byte SSH_MSG_UNIMPLEMENTED, uint32 packet sequence number of rejected message. ssh_pkt_recv has
// already counted the rejected packet. Thus its number is one below the next one expected.
int ssh_pkt_unimplemented(embed_u8 i, embed_u8 *out, embed_word *out_len, embed_word out_cap)
{
    if (i >= MAX_SSH_CONNS || out == EMBED_NULL || out_len == EMBED_NULL || out_cap < SSH_UNIMPLEMENTED_LEN)
    {
        return -1;
    }
    const embed_u32 rejected = ssh_pkt[i].seq_no_recv - 1u;
    out[0] = SSH_MSG_UNIMPLEMENTED;
    out[1] = (embed_u8)(rejected >> 24);
    out[2] = (embed_u8)(rejected >> 16);
    out[3] = (embed_u8)(rejected >> 8);
    out[4] = (embed_u8)(rejected);
    *out_len = SSH_UNIMPLEMENTED_LEN;
    return 0;
}

// ---------------------------------------------------------------------------
// RFC 4253 sec 8 - diffie-hellman-group14 engine, sec 7.2 key derivation
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// DH key generation
// ---------------------------------------------------------------------------

int ssh_dh_generate(embed_u8 i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    ssh_pkt_slot_storage(&ssh_pkt[i]);
    SshDhState *dh = &ssh_dh[i];

    // RFC 4253 sec 8: a random y with 1 < y < q, and q is (p - 1) / 2. Two zero bits at the top keep y below q, and one
    // bit at the end keeps it above 1.
    if (!protocore_rng_octets(dh->y, IDEMIP_DH_GROUP14_LEN))
    {
        return -1;
    }
    dh->y[0] &= 0x3Fu;
    dh->y[IDEMIP_DH_GROUP14_LEN - 1u] |= 0x02u;

    // f = g^y mod p  (g = 2 for group-14)
    embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_DH_GROUP14_WORK_BYTES);
    if (cell == EMBED_NULL)
    {
        return -1;
    }
    const embed_bool good = dh_group14.public_key(cell, dh->y, IDEMIP_DH_GROUP14_LEN, dh->f);
    protocore_ssh_work_end(cell);
    if (!good)
    {
        return -1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Session key derivation (RFC 4253 §7.2)
// ---------------------------------------------------------------------------

// Hash the shared secret K, right-aligned in @p K_be, with the encoding of the exchange hash (RFC 4253 sec 7.2). The K
// of a classical method is an mpint. The K of a hybrid is a string: the hash output of @p k_str_len octets, with no
// sign octet and each zero octet in front.
static inline void hash_K(embed_u8 *work, const embed_u8 K_be[256], embed_bool k_is_string, embed_word k_str_len)
{
    if (k_is_string)
    {
        hash_string(work, K_be + (256 - k_str_len), k_str_len);
    }
    else
    {
        hash_mpint(work, K_be, 256);
    }
}

// The region of the caller, split by offset, as the own borrow of the connection is. The exchange hash works out of the
// front, and the K1 || K2 chain grows behind it. A caller hands in PROTOCORE_SSH_KDF_BORROW bytes.
#define SSH_KDF_OFF_HASH 0u
#define SSH_KDF_OFF_ACC (SSH_KDF_OFF_HASH + PROTOCORE_SSH_KEXHASH_BORROW)
EMBED_STATIC_ASSERT(SSH_KDF_OFF_ACC + SSH_KDF_MAX <= PROTOCORE_SSH_KDF_BORROW,
                    "PROTOCORE_SSH_KDF_BORROW is short of the exchange-hash region and the K1 || K2 chain - "
                    "raise it in protocore_config.h, which sums it into the secure arena");

// RFC 4253 §7.2 key derivation, for any length, over the hash of the KEX method. That is SHA-256 or SHA-512, through
// SshKexHash / @p is512.
//   K1 = HASH(K || H || X || session_id)   (X = label byte); Ki+1 = HASH(K || H || K1..Ki)
//   key = K1 || K2 || ...   For the first KEX session_id == H; on a re-key it is the first KEX's H.
// @p h_len / @p sid_len are the exchange-hash / session-id lengths. When K is a hybrid string it is
// @p k_str_len octets (the KEX hash length). @p out_len up to SSH_KDF_MAX.
void ssh_kdf_derive(const SshKdfInputs *in, char label, embed_u8 *out, embed_word out_len)
{
    if (out_len > SSH_KDF_MAX)
    {
        out_len = SSH_KDF_MAX; // bounded: every negotiated algorithm needs <= 64 B today
    }
    embed_u8 *work = in->work + SSH_KDF_OFF_HASH;
    embed_u8 *acc = in->work + SSH_KDF_OFF_ACC; // K1 || K2 || ... accumulated for the chain hash
    embed_word have = 0;

    SshKexHashV.init_args.is512 = in->is512;
    SshKexHash.init(work);
    const embed_word blk = SshKexHashV.len;       // 32 or 64, the bound hash's own length
    const embed_word k_str_len = SshKexHashV.len; // a hybrid K is one HASH output wide
    hash_K(work, in->K_be, in->k_is_string, k_str_len);
    hash_bytes(work, in->H, in->h_len);
    embed_u8 lbl = (embed_u8)label;
    hash_bytes(work, &lbl, 1);
    hash_bytes(work, in->session_id, in->sid_len);
    SshKexHashV.final_args.out = acc; // acc[0..blk-1] = K1
    SshKexHash.final(work);
    have = blk;

    // Each block fits acc. The value blk is only 32 or 64, the length of the bound hash, and SSH_KDF_MAX is a multiple
    // of both. The count have grows in whole steps of blk, and out_len is at most SSH_KDF_MAX.
    EMBED_STATIC_ASSERT(SSH_KDF_MAX % 64u == 0u, "the K1 || K2 chain must hold a whole count of SHA-512 blocks");
    while (have < out_len)
    {
        SshKexHashV.init_args.is512 = in->is512;
        SshKexHash.init(work);
        hash_K(work, in->K_be, in->k_is_string, k_str_len);
        hash_bytes(work, in->H, in->h_len);
        hash_bytes(work, acc, have); // all prior blocks
        SshKexHashV.final_args.out = acc + have;
        SshKexHash.final(work);
        have += blk;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = acc, .bytes = out_len);
    mmgr_buf_zero(acc, SSH_KDF_MAX); // the cipher key, the IV and both MAC keys pass through here
}

// Install the key material of one direction into the own keymat of the connection. RFC 4253 sec 7.2 fixes the labels by
// direction. Client to server takes 'A' (IV), 'C' (key) and 'E' (MAC), and server to client takes 'B', 'D' and 'F'. The
// negotiated cipher of that direction decides which of them it needs. The step derives each value directly into the
// field that owns it. Thus no other place holds it.
static void install_direction(SshKeyMat *km, const SshKdfInputs *in, embed_bool c2s, embed_u8 cipher_alg,
                              embed_u8 mac_alg)
{
    char iv_label = 'B';
    char key_label = 'D';
    char mac_label = 'F';
    embed_u8 *chacha_key = km->chacha_key_s2c;
    embed_u8 *aes_key = km->aes_key_s2c;
    embed_u8 *aes_iv = km->aes_iv_s2c;
    embed_u8 *mac_key = km->mac_key_s2c;
    if (c2s)
    {
        iv_label = 'A';
        key_label = 'C';
        mac_label = 'E';
        chacha_key = km->chacha_key_c2s;
        aes_key = km->aes_key_c2s;
        aes_iv = km->aes_iv_c2s;
        mac_key = km->mac_key_c2s;
    }

    if (cipher_alg == SSH_CIPHER_CHACHA20POLY1305)
    {
        // A 512-bit key (K_main || K_header) from the sec 7.2 extension chain; no IV, no MAC key.
        ssh_kdf_derive(in, key_label, chacha_key, IDEMIP_CHACHA20_POLY1305_SSH_KEY_LEN);
        return;
    }

    // The IV field takes the leading bytes of the derived stream, and the KDF copies those bytes.
    ssh_kdf_derive(in, iv_label, aes_iv, IDEMIP_AES_BLOCK);

    if (cipher_alg == SSH_CIPHER_AES256GCM)
    {
        // RFC 5647: this mode has no MAC key. The nonce is the low 12 octets of the IV.
        ssh_kdf_derive(in, key_label, aes_key, IDEMIP_AES256_KEY_LEN);
        return;
    }

    // aes256-ctr keeps the raw key and the running counter; the schedule is rebuilt per packet in the
    // shared crypto scratch. It is the only cipher that also needs a separate MAC key.
    ssh_kdf_derive(in, key_label, aes_key, IDEMIP_AES256_KEY_LEN);
    ssh_kdf_derive(in, mac_label, mac_key, ssh_mac_len(mac_alg));
}

void ssh_kex_install_keys(embed_u8 i, const SshKdfInputs *in)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    // The exchange hash and this KDF work out of the own bytes of the connection. That is the same borrow as the wire
    // and the packet MAC.
    ssh_pkt_slot_storage(&ssh_pkt[i]);
    // RFC 4253 sec 7.3: install into the epoch that no direction reads. Thus the live keys continue to decrypt until
    // the NEWKEYS of each direction moves it across.
    SshKeyMat *km = &ssh_keys[i][1u - ssh_sess[i].out.epoch];
    const SshSession *s = &ssh_sess[i]; // the connection holds what its two directions negotiated
    // The work bytes come from the connection, and not from the caller. They exist only after the borrow above. Thus a
    // caller cannot name them.
    SshKdfInputs kin = *in;
    kin.work = ssh_pkt[i].crypto_work;
    km->cipher_mode_c2s = s->cipher_alg_c2s;
    km->cipher_mode_s2c = s->cipher_alg_s2c;
    km->mac_mode_c2s = s->mac_alg_c2s;
    km->mac_mode_s2c = s->mac_alg_s2c;

    install_direction(km, &kin, EMBED_TRUE, s->cipher_alg_c2s, s->mac_alg_c2s);
    install_direction(km, &kin, EMBED_FALSE, s->cipher_alg_s2c, s->mac_alg_s2c);
    km->active = EMBED_TRUE;
}
// ---------------------------------------------------------------------------
// RFC 4253 sec 7.2 - key material
// ---------------------------------------------------------------------------
SshKeyMat ssh_keys[MAX_SSH_CONNS][2];
SshDhState ssh_dh[MAX_SSH_CONNS];

// ---------------------------------------------------------------------------
// RFC 4253 sec 6 - the outbound seam every layer above frames through
// ---------------------------------------------------------------------------

// Build and send SSH_MSG_DISCONNECT("too many authentication failures"), and the caller then closes. RFC 4253 sec 11.1:
// byte SSH_MSG_DISCONNECT, uint32 reason code, string description, string language tag. The language tag is empty, as
// the note of sec 11.1 recommends.
int ssh_pkt_build_disconnect(embed_u32 reason_code, const char *desc, embed_word desc_len, embed_u8 *out,
                             embed_word *out_len, embed_word cap)
{
    if (out == EMBED_NULL || out_len == EMBED_NULL || desc == EMBED_NULL)
    {
        return -1;
    }
    const embed_word need = 13u + desc_len; // 1 msg + 4 reason + 4 desc length + desc + 4 language tag
    if (cap < need)
    {
        return -1; // fail closed: no room for the whole message. Thus build none of it
    }
    embed_word o = 0;
    out[o++] = SSH_MSG_DISCONNECT;
    out[o++] = (embed_u8)(reason_code >> 24); // reason code (uint32, big-endian)
    out[o++] = (embed_u8)(reason_code >> 16);
    out[o++] = (embed_u8)(reason_code >> 8);
    out[o++] = (embed_u8)(reason_code);
    out[o++] = (embed_u8)(desc_len >> 24); // description (uint32 length + bytes)
    out[o++] = (embed_u8)(desc_len >> 16);
    out[o++] = (embed_u8)(desc_len >> 8);
    out[o++] = (embed_u8)(desc_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = desc, .bytes = desc_len);
    o += desc_len;
    out[o++] = 0; // language tag: empty string (4-byte length 0)
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    *out_len = o;
    return 0;
}

// ---------------------------------------------------------------------------
// RFC 4253 - message numbers 1 to 49
// ---------------------------------------------------------------------------

// The texts of the two DISCONNECT messages of the dispatch.
static const char KEX_FAILED_TEXT[] = "key exchange failed";
static const char SERVICE_TEXT[] = "service not available";
EMBED_STATIC_ASSERT(SSH_PKT_BUF_SIZE >= 13u + EMBED_SIZEOF(KEX_FAILED_TEXT) &&
                        SSH_PKT_BUF_SIZE >= 13u + EMBED_SIZEOF(SERVICE_TEXT),
                    "the reply buffer must hold each DISCONNECT of the dispatch: raise SSH_PKT_BUF_SIZE");

// Sends SSH_MSG_DISCONNECT with @p reason and @p text to the peer of connection @p i, and builds it in @p reply. The
// caller then closes the connection (RFC 4253 sec 11.1).
static void disconnect_send(embed_u8 i, embed_u32 reason, const char *text, embed_word text_len, mmgr_span reply)
{
    embed_word len = 0;
    (void)ssh_pkt_build_disconnect(reason, text, text_len, reply.buf, &len, reply.cap); // the assert above bounds it
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.payload = reply.buf;
    SshNetworkV.msg.len = len;
    SshNetwork.emit(protocore_ssh_network_span());
}

int ssh_transport_dispatch(embed_u8 i, embed_u8 msg_type, const embed_u8 *payload, embed_word len)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    SshSession *s = &ssh_sess[i];

    // The reply buffer is a borrow for this dispatch, and not on the worker stack. It is the single largest frame on
    // the SSH path. The handshake below it is the deepest call chain in the library. The call temporary_buf_alloc binds
    // the capacity to the allocation.
    mmgr_span reply = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner()),
        .cap = SSH_PKT_BUF_SIZE);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = reply))
    {
        return -1; // arena exhausted: fail closed, the caller drops the connection
    }
    embed_word n = 0;

    switch (msg_type)
    {
    case SSH_MSG_IGNORE:
    case SSH_MSG_DEBUG:         // RFC 4253 sec 11.3: display or discard; never answer.
    case SSH_MSG_UNIMPLEMENTED: // RFC 4253 sec 11.4: an answer to it with another one makes a loop.
    case SSH_MSG_EXT_INFO:      // RFC 8308: a client may send its own EXT_INFO; we ignore it
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        return 0;

    case SSH_MSG_DISCONNECT:
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        return -1; // peer is closing

    case SSH_MSG_KEXINIT:
        // Initial KEX or an in-session re-key request. Negotiate, reply with our own KEXINIT unless
        // this one already was the reply to ours, generate a fresh ephemeral, and await KEXDH_INIT.
        SshTransportV.slot = i;
        SshTransportV.pkt.payload = payload;
        SshTransportV.pkt.len = len;
        protocore_ssh_transport_kexinit_parse(protocore_ssh_transport_span());
        if (SshTransportV.i32 != 0)
        {
            // sec 7.1: with no common algorithm, both sides must disconnect. Sec 11.1 gives the reason to the peer.
            // RFC 4250 sec 4.2.2 numbers it SSH_DISCONNECT_KEY_EXCHANGE_FAILED.
            disconnect_send(i, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, KEX_FAILED_TEXT, EMBED_SIZEOF(KEX_FAILED_TEXT) - 1,
                            reply);
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        // RFC 4253 sec 7.1: a party must reply with its own SSH_MSG_KEXINIT, unless the received one is already a
        // reply. An answer to a reply breaks that rule. It also builds I_S again with a new cookie, after the peer
        // hashed the old one.
        PhaseMachineV.kexinit_needs_reply_args.i = i;
        PhaseMachine.kexinit_needs_reply(protocore_ssh_transport_span());
        if (PhaseMachineV.ok)
        {
            // The build cannot fail here. The connection is in the pool, and an assert bounds the length of the
            // KEXINIT.
            SshTransportV.slot = i;
            SshTransportV.out_args.out = reply.buf;
            SshTransportV.out_args.cap = reply.cap;
            protocore_ssh_transport_kexinit_build(protocore_ssh_transport_span());
            SshNetworkV.ssh_slot = i;
            SshNetworkV.msg.payload = reply.buf;
            SshNetworkV.msg.len = SshTransportV.out_args.out_len;
            SshNetwork.emit(protocore_ssh_network_span());
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        // With no ephemeral key, the exchange cannot go on, and the caller drops the connection
        SshTransportV.slot = i;
        protocore_ssh_transport_kex_generate(protocore_ssh_transport_span());
        return SshTransportV.i32;

    case SSH_MSG_KEXDH_INIT:
        PhaseMachineV.admits_kexdh_init_args.i = i;
        PhaseMachine.admits_kexdh_init(protocore_ssh_transport_span());
        if (!PhaseMachineV.ok)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        // RFC 4253 sec 7.1: the client sent this before the reply, on a guess that the negotiation did not select. Thus
        // it is for an algorithm that the peers did not agree on. Drop it and wait for the real one.
        if (s->drop_guessed_kex_pkt)
        {
            s->drop_guessed_kex_pkt = EMBED_FALSE;
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return 0;
        }
        SshTransportV.slot = i;
        SshTransportV.pkt.payload = payload;
        SshTransportV.pkt.len = len;
        SshTransportV.out_args.out = reply.buf;
        SshTransportV.out_args.cap = reply.cap;
        protocore_ssh_transport_kexdh_reply(protocore_ssh_transport_span());
        n = SshTransportV.out_args.out_len;
        if (SshTransportV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span()); // KEXDH_REPLY
        {
            embed_u8 newkeys = SSH_MSG_NEWKEYS;
            SshNetworkV.ssh_slot = i;
            SshNetworkV.msg.payload = &newkeys;
            SshNetworkV.msg.len = 1;
            SshNetwork.emit(protocore_ssh_network_span()); // server NEWKEYS (this one still goes out unencrypted)
            SshTransportV.slot = i;
            protocore_ssh_transport_newkeys_sent(
                protocore_ssh_transport_span()); // ...but the outbound direction encrypts from the next packet on
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        return 0; // ssh_kexdh_handle advanced phase to NEWKEYS

    case SSH_MSG_NEWKEYS:
        // RFC 4253 sec 7.3: a NEWKEYS that ends no key exchange is a protocol error. Thus the
        // connection goes down and not switching keys.
        SshTransportV.slot = i;
        protocore_ssh_transport_newkeys_complete(protocore_ssh_transport_span());
        if (SshTransportV.i32 != 0) // activate encryption; → SERVICE or OPEN
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        // RFC 8308: with encryption now active, advertise the signature algorithms that this end accepts for pubkey
        // userauth (server-sig-algs). Thus a modern client signs with an RSA key. If not, it reports "no mutual
        // signature algorithm". First encrypted message, before the SERVICE_REQUEST of the client.
        //
        // RFC 8308 sec 2.4 gives a server two places to send it, and this end uses the first NEWKEYS. A re-key reads
        // ext-info-c again from the new KEXINIT. Thus, without this, the message goes out again on every re-key. Staged
        // and called before the condition. A call inside the `&&` runs it also when the two flags say that the message
        // is not due.
        embed_bool ext_info_built = EMBED_FALSE;
        if (s->ext_info_enabled && !s->ext_info_sent)
        {
            int extension_n = Extension.build(protocore_ssh_transport_span(), reply.buf, &n, reply.cap);
            ext_info_built = (extension_n == 0);
        }
        if (ext_info_built)
        {
            s->ext_info_sent = EMBED_TRUE;
            SshNetworkV.ssh_slot = i;
            SshNetworkV.msg.payload = reply.buf;
            SshNetworkV.msg.len = n;
            SshNetwork.emit(protocore_ssh_network_span()); // fail: EXT_INFO is ~90 bytes and buf is SSH_PKT_BUF_SIZE
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        return 0;

    case SSH_MSG_SERVICE_REQUEST:
        // RFC 4253 §10: a service request is valid only after the key exchange is complete. NEWKEYS moves the phase to
        // SSH_PHASE_SERVICE, and turns on encryption. A rejection in each earlier phase stops a client that goes from
        // DH_INIT directly to userauth in cleartext. Such a client skips the whole key exchange + host-key
        // verification.
        PhaseMachineV.admits_service_request_args.i = i;
        PhaseMachine.admits_service_request(protocore_ssh_transport_span());
        if (!PhaseMachineV.ok)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        // sec 10: "If the server rejects the service request, it SHOULD send an appropriate
        // SSH_MSG_DISCONNECT message and MUST disconnect."
        if (ssh_transport_service_request(payload, len, reply.buf, &n, reply.cap) != 0)
        {
            disconnect_send(i, SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, SERVICE_TEXT, EMBED_SIZEOF(SERVICE_TEXT) - 1,
                            reply);
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span());
        PhaseMachineV.service_done_args.i = i;
        PhaseMachine.service_done(protocore_ssh_transport_span());
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        return 0;

    default:
        break;
    }
    protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
    // 50 and above are not ours: sec 6 hands them to the authentication protocol.
    SshAuthV.slot = i;
    SshAuthV.msg_type = msg_type;
    SshAuthV.msg.payload = payload;
    SshAuthV.msg.len = len;
    SshAuth.dispatch(protocore_ssh_auth_span());
    return SshAuthV.i32;
}

// ---------------------------------------------------------------------------
// Service request (RFC 4253 §10)
// ---------------------------------------------------------------------------

int ssh_transport_service_request(const embed_u8 *payload, embed_word len, embed_u8 *out, embed_word *out_len,
                                  embed_word cap)
{
    if (len < 1 || payload[0] != SSH_MSG_SERVICE_REQUEST)
    {
        return -1;
    }

    embed_word off = 1;
    char svc[32];
    if (!read_string(payload, len, &off, svc, EMBED_SIZEOF(svc)))
    {
        return -1;
    }
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = svc, .other = "ssh-userauth", .cap = EMBED_SIZEOF(svc),
                    .ci = EMBED_FALSE))
    {
        return -1;
    }

    // SERVICE_ACCEPT: byte(6) || string("ssh-userauth")
    static const char name[] = "ssh-userauth";
    embed_u32 nl = (embed_u32)(EMBED_SIZEOF(name) - 1);
    if (cap < 1 + 4 + nl)
    {
        return -1;
    }
    out[0] = SSH_MSG_SERVICE_ACCEPT;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = nl, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 5, .src = name, .bytes = nl);
    *out_len = 5 + nl;
    return 0;
}

// ---------------------------------------------------------------------------
// Public key algorithms (RFC 4253 sec 6.6)
// ---------------------------------------------------------------------------

// True when @p blob holds a public key in one of the formats that this build decodes. RFC 4252 sec 7 lets a client
// offer each public key algorithm for authentication, also one that the key exchange did not negotiate. A server that
// does not support the algorithm must reject the request. This end verifies these four, and ssh_extinfo_build
// advertises them as server-sig-algs.
//
// The name must also agree with its blob, because the own type string of the blob selects the parser. The parser
// parse_rsa_pubkey reads a string("ssh-rsa") blob under each RSA signature name. The parser parse_ed25519_pubkey reads
// a string("ssh-ed25519"), and parse_ecdsa_pubkey a string("ecdsa-sha2-nistp256").
embed_bool ssh_kex_shared_secret(const SshKexEphemeral *e, const embed_u8 *peer_pub, embed_u32 peer_pub_len,
                                 embed_u8 k_be[256])
{
    if (e == EMBED_NULL || peer_pub == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = k_be, .val = 0, .bytes = 256);
    switch (e->alg)
    {
    case SSH_KEX_CURVE25519: {
        // The shared secret goes straight into the last 32 octets of k_be.
        if (peer_pub_len != 32)
        {
            return EMBED_FALSE;
        }
        if (!ssh_x25519_shared(e->priv, peer_pub, k_be + (256 - 32)))
        {
            mmgr_buf_zero(k_be, 256);
            return EMBED_FALSE;
        }
        return EMBED_TRUE;
    }
    case SSH_KEX_ECDH_NISTP256: {
        // The x coordinate of the shared point goes straight into the last 32 octets of k_be. A refused point leaves
        // k_be all zero.
        if (peer_pub_len != IDEMIP_ECDSA_P256_PUBLIC_LEN)
        {
            return EMBED_FALSE;
        }
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ECDH_P256_WORK_BYTES);
        const embed_bool agreed =
            (embed_bool)(cell != EMBED_NULL &&
                         ecdh_p256.shared(cell, e->priv, peer_pub, k_be + (256 - IDEMIP_ECDH_P256_LEN)));
        protocore_ssh_work_end(cell);
        if (!agreed)
        {
            mmgr_buf_zero(k_be, 256);
        }
        return agreed;
    }
    case SSH_KEX_DH_GROUP14:
        return ssh_group14_shared(e->priv, 32u, peer_pub, peer_pub_len, k_be);
#if PROTOCORE_ENABLE_PQC_KEX
    case SSH_KEX_MLKEM768_X25519: {
        // S_REPLY = ciphertext(1088) || Q_S(32). Decaps recovers K_PQ; X25519 gives K_CL. The hybrid's
        // combined secret K = SHA256(K_PQ || K_CL) is a fixed 32-byte string (right-aligned in k_be).
        if (peer_pub_len != IDEMIP_ML_KEM_CIPHER_LEN + 32 || e->hybrid_sk == EMBED_NULL)
        {
            return EMBED_FALSE;
        }
        embed_u8 k_pq[32], k_cl[32];
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_ML_KEM_WORK_BYTES);
        const embed_bool opened =
            (embed_bool)(cell != EMBED_NULL && ml_kem.decaps(cell, e->hybrid_sk, IDEMIP_ML_KEM_SECRET_LEN, peer_pub,
                                                             IDEMIP_ML_KEM_CIPHER_LEN, k_pq));
        protocore_ssh_work_end(cell);
        if (!opened || !ssh_x25519_shared(e->priv, peer_pub + IDEMIP_ML_KEM_CIPHER_LEN, k_cl))
        {
            mmgr_buf_zero(k_pq, EMBED_SIZEOF(k_pq));
            mmgr_buf_zero(k_cl, EMBED_SIZEOF(k_cl));
            return EMBED_FALSE;
        }
        return ssh_mlkem_join(k_pq, k_cl, k_be + (256 - 32));
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    case SSH_KEX_SNTRUP761_X25519: {
        // S_REPLY = ciphertext(1039) || Q_S(32). Decaps recovers K_PQ; X25519 gives K_CL. The combined
        // secret K = SHA512(K_PQ || K_CL) is a fixed 64-byte string (right-aligned in k_be).
        if (peer_pub_len != IDEMIP_SNTRUP761_CIPHER_LEN + 32 || e->hybrid_sk == EMBED_NULL)
        {
            return EMBED_FALSE;
        }
        embed_u8 k_pq[IDEMIP_SNTRUP761_SHARED_LEN], k_cl[32];
        embed_u8 *const cell = protocore_ssh_work_take(IDEMIP_SNTRUP761_WORK_BYTES);
        const embed_bool opened =
            (embed_bool)(cell != EMBED_NULL && sntrup761.decaps(cell, e->hybrid_sk, IDEMIP_SNTRUP761_SECRET_LEN,
                                                                peer_pub, IDEMIP_SNTRUP761_CIPHER_LEN, k_pq));
        protocore_ssh_work_end(cell);
        if (!opened || !ssh_x25519_shared(e->priv, peer_pub + IDEMIP_SNTRUP761_CIPHER_LEN, k_cl))
        {
            mmgr_buf_zero(k_pq, EMBED_SIZEOF(k_pq));
            mmgr_buf_zero(k_cl, EMBED_SIZEOF(k_cl));
            return EMBED_FALSE;
        }
        return ssh_sntrup_join(k_pq, k_cl, k_be + (256 - 64));
    }
#endif
    default:
        // A key exchange that this build leaves out has no shared secret.
        break;
    }
    return EMBED_FALSE;
}

embed_bool ssh_pubkey_algo_supported(const char *pk_algo, const embed_u8 *blob, embed_u32 blob_len)
{
    if (pk_algo == EMBED_NULL || blob == EMBED_NULL || blob_len < 4)
    {
        return EMBED_FALSE;
    }
    const char *blob_type = EMBED_NULL;
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pk_algo, .other = HOSTKEY_ED, .cap = SSH_AUTH_ALGO_MAX,
                   .ci = EMBED_FALSE))
    {
        blob_type = "ssh-ed25519";
    }
    else if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pk_algo, .other = HOSTKEY_ECDSA, .cap = SSH_AUTH_ALGO_MAX,
                        .ci = EMBED_FALSE))
    {
        blob_type = "ecdsa-sha2-nistp256";
    }
    else if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pk_algo, .other = SSH_RSA_SIG_ALG_SHA256,
                        .cap = SSH_AUTH_ALGO_MAX, .ci = EMBED_FALSE) ||
             EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pk_algo, .other = SSH_RSA_SIG_ALG_SHA512,
                        .cap = SSH_AUTH_ALGO_MAX, .ci = EMBED_FALSE))
    {
        blob_type = "ssh-rsa";
    }
    else
    {
        return EMBED_FALSE; // an algorithm this end does not verify
    }

    const embed_u32 tlen =
        (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = blob_type, .cap = SSH_AUTH_ALGO_MAX);
    return blob_len >= 4u + tlen &&
           (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blob, .width = MMGR_ENDIAN_32) == tlen &&
           EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob + 4, .other = blob_type, .bytes = tlen) == 0;
}

// The key type that a blob names, and the buffers for its parts. A connection has them on the temporary tier for one
// call. This is the deepest call chain of the library, and thus the parts are not on the stack.
typedef struct
{
    embed_bool is_ed;    ///< the blob names ssh-ed25519
    embed_bool is_ecdsa; ///< the blob names ecdsa-sha2-nistp256; a blob with none of the two is RSA
    mmgr_span n_be;      ///< the RSA modulus, big-endian
    mmgr_span e_be;      ///< the RSA public exponent, big-endian
    mmgr_span ed_pub;    ///< the Ed25519 public key
    mmgr_span ec_pub;    ///< the P-256 public point
} SshPubkeyParts;

static mmgr_span pubkey_part_alloc(embed_word bytes)
{
    return EMBED_CALL(spat.from, SpatiumCfg,
                      .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(bytes, protocore_plain_owner()),
                      .cap = bytes);
}

static void pubkey_parts_release(const SshPubkeyParts *parts)
{
    protocore_plain_guard()->buf_release(parts->ec_pub.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(parts->ed_pub.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(parts->e_be.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(parts->n_be.buf, protocore_plain_owner());
}

// Takes the buffers, and parses @p blob into them. On EMBED_FALSE the function gives the buffers back. On EMBED_TRUE
// the caller gives them back with pubkey_parts_release.
static embed_bool pubkey_parts_parse(const embed_u8 *blob, embed_u32 blob_len, SshPubkeyParts *parts)
{
    parts->is_ed = blob_len >= 4 + 11 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob,
                                                    .other = "\x00\x00\x00\x0b"
                                                             "ssh-ed25519",
                                                    .bytes = 4 + 11) == 0;
    parts->is_ecdsa = blob_len >= 4 + 19 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob,
                                                       .other = "\x00\x00\x00\x13"
                                                                "ecdsa-sha2-nistp256",
                                                       .bytes = 4 + 19) == 0;
    parts->n_be = pubkey_part_alloc(PROTOCORE_RSA_KEY_BYTES);
    parts->e_be = pubkey_part_alloc(4);
    parts->ed_pub = pubkey_part_alloc(32);
    parts->ec_pub = pubkey_part_alloc(IDEMIP_ECDSA_P256_PUBLIC_LEN);
    embed_bool parsed = EMBED_FALSE;
    if (EMBED_CALL(spat.ok, SpatiumCfg, .span = parts->n_be) && EMBED_CALL(spat.ok, SpatiumCfg, .span = parts->e_be) &&
        EMBED_CALL(spat.ok, SpatiumCfg, .span = parts->ed_pub) &&
        EMBED_CALL(spat.ok, SpatiumCfg, .span = parts->ec_pub))
    {
        if (parts->is_ed)
        {
            parsed = parse_ed25519_pubkey(blob, blob_len, parts->ed_pub.buf);
        }
        else if (parts->is_ecdsa)
        {
            parsed = parse_ecdsa_pubkey(blob, blob_len, parts->ec_pub.buf);
        }
        else
        {
            parsed = parse_rsa_pubkey(blob, blob_len, parts->n_be.buf, parts->e_be.buf);
        }
    }
    if (!parsed)
    {
        pubkey_parts_release(parts);
    }
    return parsed;
}

embed_bool ssh_pubkey_blob_valid(const embed_u8 *blob, embed_u32 blob_len)
{
    SshPubkeyParts parts;
    if (!pubkey_parts_parse(blob, blob_len, &parts))
    {
        return EMBED_FALSE;
    }
    pubkey_parts_release(&parts);
    return EMBED_TRUE;
}

// Verify @p sig over @p signed_data against the public key in @p blob. The key type comes from the blob; @p pk_algo
// only steers the RSA signature hash (RFC 8332).
embed_bool ssh_pubkey_verify(embed_u8 i, const char *pk_algo, const embed_u8 *blob, embed_u32 blob_len,
                             const embed_u8 *sig, embed_u32 sig_len, const embed_u8 *signed_data, embed_word signed_len)
{
    SshPubkeyParts parts;
    if (i >= MAX_SSH_CONNS || !pubkey_parts_parse(blob, blob_len, &parts))
    {
        return EMBED_FALSE;
    }

    // For RSA, the algorithm name of the client selects the signature hash (RFC 8332), and not the key blob. The name
    // rsa-sha2-512 -> SHA-512, and SHA-256 for each other name.
    embed_word rh = IDEMIP_SHA256_LEN;
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pk_algo, .other = SSH_RSA_SIG_ALG_SHA512,
                   .cap = SSH_AUTH_ALGO_MAX, .ci = EMBED_FALSE))
    {
        rh = IDEMIP_SHA512_LEN;
    }
    embed_bool sig_ok = EMBED_FALSE;
    if (parts.is_ed)
    {
        // The verify step reads 64 octets of the signature. The peer gives the length, thus the test of it is first.
        sig_ok = sig_len == 64 && ssh_ed25519_holds(parts.ed_pub.buf, signed_data, signed_len, sig);
    }
    else if (parts.is_ecdsa)
    {
        mmgr_span ec_sig = EMBED_CALL(spat.from, SpatiumCfg,
                                      .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(
                                          IDEMIP_ECDSA_P256_SIG_LEN, protocore_plain_owner()),
                                      .cap = IDEMIP_ECDSA_P256_SIG_LEN);
        sig_ok = EMBED_CALL(spat.ok, SpatiumCfg, .span = ec_sig) && parse_ecdsa_sig(sig, sig_len, ec_sig.buf) &&
                 ssh_ecdsa_holds(parts.ec_pub.buf, signed_data, signed_len, ec_sig.buf);
        protocore_plain_guard()->buf_release(ec_sig.buf, protocore_plain_owner());
    }
    else
    {
        const RsaMessage message = {.text = signed_data, .len = signed_len, .digest = rh};
        sig_ok = ssh_rsa_holds(parts.n_be.buf, parts.e_be.buf, &message, sig, sig_len);
    }
    pubkey_parts_release(&parts);
    return sig_ok;
}

// ---------------------------------------------------------------------------
// Key re-exchange (RFC 4253 sec 9)
// ---------------------------------------------------------------------------

// The volume budget (packet count) or the time budget since the last KEX can run out while no re-key is in progress.
// Then send a new KEXINIT. Thus a session with a long life or high throughput re-keys in place, and does not drop at
// the sequence-number wrap. The KEXINIT dispatch carries it on.
void ssh_transport_key_re_exchange(embed_u8 i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    const SshSession *const s = &ssh_sess[i];
    PhaseMachineV.admits_rekey_args.i = i;
    PhaseMachine.admits_rekey(protocore_ssh_transport_span());
    if (!PhaseMachineV.ok)
    {
        return;
    }
    embed_u32 elapsed = Clock.ms - s->last_kex_ms;
    SshTransportV.rekey.seq_send = ssh_pkt[i].seq_no_send - s->last_kex_seq_send;
    SshTransportV.rekey.seq_recv = ssh_pkt[i].seq_no_recv - s->last_kex_seq_recv;
    SshTransportV.rekey.elapsed_ms = elapsed;
    SshTransportV.rekey.pkt_threshold = SSH_REKEY_PACKET_THRESHOLD;
    SshTransportV.rekey.time_threshold_ms = SSH_REKEY_TIME_MS;
    protocore_ssh_transport_rekey_due(protocore_ssh_transport_span());
    if (!SshTransportV.ok)
    {
        return;
    }
    // The peer can send channel messages until it reads the KEXINIT of this end (RFC 4253 sec 7.1). Thus a due re-key
    // starts after a pause in the data, when few of them are on the way.
    PhaseMachineV.rekey_wait_args.i = i;
    PhaseMachine.rekey_wait(protocore_ssh_transport_span());
    if (Clock.ms - s->last_data_ms < PROTOCORE_SSH_REKEY_QUIET_MS || s->held_len != 0u)
    {
        return;
    }
#if PROTOCORE_SSH_LONG_PACKETS
    if (ssh_pkt[i].lp.on)
    {
        return; // the packet that passes in parts has the bytes that an exchange works out of
    }
#endif
    embed_u8 *buf =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_secure_owner());
    embed_word n = 0;
    SshTransportV.slot = i;
    SshTransportV.out_args.out = buf;
    SshTransportV.out_args.cap = SSH_PKT_BUF_SIZE;
    if (buf)
    {
        protocore_ssh_transport_begin_rekey(protocore_ssh_transport_span());
        n = SshTransportV.out_args.out_len;
    }
    if (buf && SshTransportV.i32 == 0)
    {
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span());
    }
    protocore_secure_guard()->buf_release(buf, protocore_secure_owner());
}

// ---------------------------------------------------------------------------
// Protocol version exchange (RFC 4253 sec 4.2)
// ---------------------------------------------------------------------------

// Take the peer identification string off @p buf. Returns 1 when the string is whole and the phase moves forward.
// Returns 0 while the step needs more bytes, and -1 on a string that the section does not admit. The step leaves @p off
// at the first byte of the binary packet protocol after it.
int ssh_transport_version_exchange_recv(embed_u8 i, const embed_u8 *buf, embed_word n, embed_word *off)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    PhaseMachineV.admits_ident_args.i = i;
    PhaseMachine.admits_ident(protocore_ssh_transport_span());
    if (!PhaseMachineV.ok)
    {
        return 1;
    }
    SshTransportV.slot = i;
    SshTransportV.pkt.data = buf;
    SshTransportV.pkt.len = n;
    protocore_ssh_transport_recv_ident(protocore_ssh_transport_span());
    const embed_word consumed = SshTransportV.pkt.consumed;
    const int rc = SshTransportV.i32;
    if (rc < 0)
    {
        return -1;
    }
    if (rc == 0)
    {
        return 0;
    }
    *off = consumed;
    return 1;
}

#endif // PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
