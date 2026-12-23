// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "cellularum_laboro/cellularum_laboro.h" // cellul.len / cellul.eq - the bounded string verbs
#include "crypto/aead/aesgcm/aesgcm.h"
#include "crypto/aead/chachapoly/chachapoly.h"
#include "crypto/asymmetric/bignum/bignum.h"         // Bignum, protocore_bignum
#include "crypto/asymmetric/curve25519/curve25519.h" // Curve25519 (curve25519-sha256 KEX)
#include "crypto/asymmetric/ecdsa/ecdsa.h"           // protocore_ecdsa_p256_* (ecdsa-sha2-nistp256 host key)
#include "crypto/asymmetric/ed25519/ed25519.h"       // protocore_ed25519 host-key sign
#include "crypto/asymmetric/rsa/rsa.h"               // PROTOCORE_RSA_KEY_BYTES / _SIG_BYTES - the host-key sizes
#include "crypto/cipher/aes256ctr/aes256ctr.h"       // PROTOCORE_AES256CTR_KEY_LEN / _CTR_LEN - the cipher key and IV
#include "crypto/ct_eq/ct_eq.h"                      // protocore_ct_eq
#include "crypto/hash/sha256/sha256.h"
#include "crypto/mac/hmac_sha256/hmac_sha256.h"
#include "crypto/mac/hmac_sha512/hmac_sha512.h"
#include "crypto/rng/rng.h" // protocore_rand_fill
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/auth/auth.h" // ssh_auth_dispatch()
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/network/network.h"               // SshNetwork.emit()
#include "network_drivers/presentation/ssh/ssh.h"                           // ssh_conn_slot() + the memory map
#include "network_drivers/presentation/ssh/transport/extension/extension.h" // ssh_extinfo_build()
#include "network_drivers/presentation/ssh/transport/ssh_kexhash/ssh_kexhash.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h" // ssh_rsa_encode_pubkey/sign, ssh_host_pubkey, SSH_RSA_*
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // bytes.* writers / protocore_ssh_read_string_at() - the byte verbs this file frames with
#include "server/clock/clock.h"        // protocore_millis() (re-key timer)
#include "server/core/worker/worker.h" // temporary_buf_alloc - host-key staging off the worker stack
#include "verba_scribo/verba_scribo.h" // verba_scribo frame builder

#if PROTOCORE_ENABLE_PQC_KEX
#include "crypto/pqc/mlkem/mlkem.h" // MlKem (PQ/T hybrid KEX responder)
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
#include "crypto/hash/sha512/sha512.h"      // Sha512: K = SHA512(K_PQ || K_CL) of sntrup761x25519
#include "crypto/pqc/sntrup761/sntrup761.h" // Sntrup761 (sntrup761x25519 responder)
#endif
#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h" // compression negotiation
#include "network_drivers/presentation/ssh/transport/zlib/zlib.h" // ssh_deflate_bound
#endif
#ifdef PROTOCORE_SSH_KEX_BENCH
// The one owned KEX-bench context (see ssh_transport.h). Set by ssh_kex_generate / ssh_kexdh_handle; the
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

// Arrays, and not pointers, because the KEXINIT worst case below sums sizeof() over these.
// The X25519 shared secret of a low-order point: 32 zero octets (RFC 7748 sec 6.1).
static const uint8_t kSharedSecretZero[32] = {0};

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
#define SSH_S_REPLY_MAX (MLKEM768_CT_BYTES + 32)
#elif PROTOCORE_ENABLE_SSH_SNTRUP761
#define SSH_S_REPLY_MAX (PROTOCORE_SNTRUP761_CT_BYTES + 32)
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
#define SSH_ADV(name) (sizeof(name)) // sizeof includes the NUL, which pays for the comma

// kex_algorithms: every method this build advertises, plus ",ext-info-s".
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
     SSH_ADV(KEX_C25519_LIBSSH) + sizeof(",ext-info-s"))

// server_host_key_algorithms: all four, for a build that holds all key types.
#define SSH_HKLIST_MAX                                                                                                 \
    (SSH_ADV(HOSTKEY_RSA_SHA512) + SSH_ADV(HOSTKEY_RSA_SHA256) + SSH_ADV(HOSTKEY_ECDSA) + SSH_ADV(HOSTKEY_ED))

// The payload: msg + cookie + ten name-lists each with its uint32 + the guess flag + the reserved uint32.
#define SSH_KEXINIT_S_WORST                                                                                            \
    (1u + 16u + (4u + SSH_KEXLIST_MAX) + (4u + SSH_HKLIST_MAX) + (2u * (4u + sizeof(ALG_CIPHER_LIST))) +               \
     (2u * (4u + sizeof(ALG_MAC_LIST))) + (2u * (4u + sizeof(ALG_COMP_ZLIB))) + (2u * 4u) + 1u + 4u)

static_assert(PROTOCORE_SSH_KEXINIT_S_MAX >= SSH_KEXINIT_S_WORST,
              "PROTOCORE_SSH_KEXINIT_S_MAX must cover every name this build advertises: raise it in ssh_transport.h");

// The code joins the two lists in these before they get to the payload. Thus each holds its own worst case.
#define SSH_KEXLIST_BUF 192
#define SSH_HKLIST_BUF 64
static_assert(SSH_KEXLIST_BUF >= SSH_KEXLIST_MAX, "kexlist[] drops an advertised KEX name: raise SSH_KEXLIST_BUF");
static_assert(SSH_HKLIST_BUF >= SSH_HKLIST_MAX, "hklist[] drops an advertised host-key name: raise SSH_HKLIST_BUF");

// All SSH transport host-key/KEX state, which one instance owns (internal linkage). It has the runtime KEX preference
// (true = prefer the hardware-accelerated RSA/DH suite). It has the optional ssh-ed25519 host key, and ssh_rsa loads
// the RSA host key. One named owner, which other translation units cannot get to.
struct SshTransportStorage
{
    uint8_t ed_seed[32];                               ///< ssh-ed25519 host signing seed.
    uint8_t ed_pub[32];                                ///< its raw public key.
    embed_bool ed_have;                                ///< that key is in use.
    uint8_t ecdsa_priv[PROTOCORE_ECDSA_P256_PRIV_LEN]; ///< P-256 host private scalar d.
    uint8_t ecdsa_pub[PROTOCORE_ECDSA_P256_PUB_LEN];   ///< P-256 host public point (0x04||X||Y).
    embed_bool ecdsa_have;                             ///< that key is in use.
    embed_bool prefer_rsa; ///< the runtime KEX preference: prefer the accelerated RSA/DH suite.
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_TRANSPORT_OFF_CTX 0u
static_assert(SSH_TRANSPORT_OFF_CTX + sizeof(struct SshTransportStorage) <= PROTOCORE_SSH_TRANSPORT_BORROW,
              "PROTOCORE_SSH_TRANSPORT_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SSH_TRANSPORT_CTX(w)                                                                                           \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct SshTransportStorage *)(const void *)((w) + SSH_TRANSPORT_OFF_CTX),              \
        default: (struct SshTransportStorage *)(void *)((w) + SSH_TRANSPORT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_SSH_TRANSPORT_BORROW persistent bytes
} SshTransportOwnCtx;
static SshTransportOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_transport_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_TRANSPORT_BORROW));
LocusCarcerum(ssh_transport_span_site, MMGR_MAXIMUM_SECURITY(ssh_transport_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_ssh_transport_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_secure_persist_from(&ssh_transport_span_site.ssh_transport_span_cells,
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

void protocore_ssh_hostkey_ed25519_set(const uint8_t seed[32])
{
    // The public key derives through SHA-512, out of the bytes of connection 0.
    if (!ssh_pkt_slot_storage(&ssh_pkt[0]))
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_seed, .src = seed,
               .bytes = 32);
    Ed25519.pubkey(ssh_pkt[0].crypto_work, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_seed,
                   SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_pub);
    SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_have = EMBED_TRUE;
}
embed_bool protocore_ssh_hostkey_ed25519_available(void)
{
    return SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_have;
}
void protocore_ssh_hostkey_ecdsa_set(const uint8_t priv[PROTOCORE_ECDSA_P256_PRIV_LEN])
{
    // Derive and cache the public point; reject an invalid scalar (leaves ecdsa_have false).
    embed_bool ecdsa_ok =
        Ecdsa.pubkey(ssh_pkt[0].crypto_work, priv, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_pub);
    if (!ecdsa_ok)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_priv, .src = priv,
               .bytes = PROTOCORE_ECDSA_P256_PRIV_LEN);
    SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_have = EMBED_TRUE;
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
static void build_kex_list(char *out, size_t cap, embed_bool as_client)
{
    // The indicator is the list's last name. Thus it carries the separator that precedes it.
    char ext_info[SSH_EXT_INFO_INDICATOR_MAX];
    ext_info[0] = ',';
    const char *extension_text = Extension.info_indicator(protocore_ssh_transport_span(), as_client);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = ext_info + 1, .src = extension_text, .cap = sizeof(ext_info) - 1);
    size_t n = 0;
    // Post-quantum hybrids advertised first: a PQC-capable peer (OpenSSH 9.9+, which also lists them first) negotiates
    // one over classical X25519, closing the harvest-now-decrypt-later gap. Each has its own gate. Thus a build with a
    // small footprint can offer only ML-KEM. The buffer kexlist[192] holds the full list of both hybrids, with margin,
    // and thus the appends never truncate.
#if PROTOCORE_ENABLE_PQC_KEX
    char *const sb_mlkem_out = out + n;
    const size_t sb_mlkem_cap = cap - n;
    size_t sb_mlkem = 0;
    sb_mlkem = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_mlkem_out, .cap = sb_mlkem_cap, .at = sb_mlkem,
                          .text = KEX_MLKEM768);
    sb_mlkem = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = sb_mlkem_out, .cap = sb_mlkem_cap, .at = sb_mlkem,
                          .text = ",", .text_len = sizeof(",") - 1u);
    n += EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_mlkem_out, .cap = sb_mlkem_cap, .at = sb_mlkem);
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    char *const sb_sntrup_out = out + n;
    const size_t sb_sntrup_cap = cap - n;
    size_t sb_sntrup = 0;
    sb_sntrup = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_sntrup_out, .cap = sb_sntrup_cap,
                           .at = sb_sntrup, .text = KEX_SNTRUP761);
    sb_sntrup = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = sb_sntrup_out, .cap = sb_sntrup_cap,
                           .at = sb_sntrup, .text = ",", .text_len = sizeof(",") - 1u);
    n += EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_sntrup_out, .cap = sb_sntrup_cap, .at = sb_sntrup);
#endif
#if PROTOCORE_SSH_KEX_HYBRID_ONLY
    // The list holds the hybrids and the indicator. Each hybrid above ends with its comma. Thus the indicator goes in
    // with no comma of its own.
    char *const sb_ext_out = out + n;
    const size_t sb_ext_cap = cap - n;
    const size_t sb_ext = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_ext_out, .cap = sb_ext_cap, .at = 0u,
                                     .text = ext_info + 1);
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_ext_out, .cap = sb_ext_cap, .at = sb_ext) == 0)
    {
        sb_ext_out[0] = '\0';
    }
#else
    const char *c1 = KEX_C25519;
    const char *c2 = KEX_C25519_LIBSSH;
    const char *dh = KEX_DH;
    const char *ec = KEX_ECDH_NISTP256; // NIST P-256 ECDH (RFC 5656)
    if (SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa)
    {
        char *const sb157_out = out + n;
        const size_t sb157_cap = cap - n;
        size_t sb157 = 0;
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
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb157_out, .cap = sb157_cap, .at = sb157) == 0)
        {
            sb157_out[0] = '\0';
        }
    }
    else
    {
        char *const sb159_out = out + n;
        const size_t sb159_cap = cap - n;
        size_t sb159 = 0;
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
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb159_out, .cap = sb159_cap, .at = sb159) == 0)
        {
            sb159_out[0] = '\0';
        }
    }
#endif
}
static void build_hostkey_list(char *out, size_t cap, embed_bool as_client)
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
        size_t l = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = out, .cap = cap);
        char *const sb194_out = out + l;
        const size_t sb194_cap = cap - l;
        size_t sb194 = 0;
        sb194 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb194_out, .cap = sb194_cap, .at = sb194,
                           .text = l ? "," : "");
        sb194 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb194_out, .cap = sb194_cap, .at = sb194,
                           .text = cand[k].name);
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb194_out, .cap = sb194_cap, .at = sb194) == 0)
        {
            sb194_out[0] = '\0';
        }
    }
}

// RFC 4253 sec 7.1: "The first algorithm in each name-list MUST be the preferred (guessed) algorithm." Its length. With
// no comma, that is the length of the whole list.
static uint32_t namelist_first_len(const uint8_t *list, uint32_t len)
{
    uint32_t k = 0;
    while (k < len && list[k] != ',')
    {
        k++;
    }
    return k;
}

// Whether a peer's first-listed name is the same name this end lists first.
static embed_bool first_name_is(const uint8_t *peer, uint32_t peer_len, const char *ours)
{
    if (ours == NULL || ours[0] == '\0')
    {
        return EMBED_FALSE;
    }
    const size_t ol = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ours, .cap = (size_t)peer_len + 1u);
    return peer_len == ol && EMBED_CALL(memor.cmp, MemoriaCfg, .src = peer, .other = ours, .bytes = ol) == 0;
}

// RFC 4253 sec 7.1 requires the use of the algorithm when both sides make the same guess. The guess of each side is the
// first name in its kex_algorithms and its server_host_key_algorithms. Thus the guesses agree only when the peer's two
// first names are the two this end lists first. Built from the same two builders that write our KEXINIT. Thus the
// preference order has one owner.
static embed_bool same_guess(const uint8_t *peer_kex, uint32_t peer_kex_len, const uint8_t *peer_hk,
                             uint32_t peer_hk_len, embed_bool as_client)
{
    char kexlist[SSH_KEXLIST_BUF];
    char hklist[SSH_HKLIST_BUF];
    build_kex_list(kexlist, sizeof(kexlist), as_client);
    build_hostkey_list(hklist, sizeof(hklist), as_client);
    kexlist[namelist_first_len(
        (const uint8_t *)kexlist,
        (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = kexlist, .cap = sizeof(kexlist)))] = '\0';
    hklist[namelist_first_len((const uint8_t *)hklist, (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = hklist,
                                                                            .cap = sizeof(hklist)))] = '\0';
    return first_name_is(peer_kex, peer_kex_len, kexlist) && first_name_is(peer_hk, peer_hk_len, hklist);
}

// ---------------------------------------------------------------------------
// name-list membership test (RFC 4253 §7.1 - comma-separated, no spaces)
// ---------------------------------------------------------------------------

embed_bool namelist_contains(const uint8_t *list, uint32_t len, const char *want)
{
    size_t wl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = (size_t)len + 1);
    uint32_t start = 0;
    for (uint32_t i = 0; i <= len; i++)
    {
        if (i == len || list[i] == ',')
        {
            uint32_t elen = i - start;
            if (elen == wl && EMBED_CALL(memor.cmp, MemoriaCfg, .src = list + start, .other = want, .bytes = wl) == 0)
            {
                return EMBED_TRUE;
            }
            start = i + 1;
        }
    }
    return EMBED_FALSE;
}

// A negotiation candidate: the wire name, the algorithm that it selects, and if this end can do it. For example, this
// end must hold the matching host key. One type serves every family (kex / hostkey / cipher / mac / compression). Each
// family is an enum, an enum constant is an int, and the selected value goes into a uint8_t session field in all cases.
typedef struct
{
    const char *name;
    int tag;
    embed_bool avail;
} AlgCand;

// Index of the first available candidate whose name is exactly [tok, tok+tlen), or -1.
static int cand_match(const uint8_t *tok, uint32_t tlen, const AlgCand *cands, int n)
{
    for (int c = 0; c < n; c++)
    {
        size_t cl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = cands[c].name, .cap = (size_t)tlen + 1);
        if (cands[c].avail && cl == tlen &&
            EMBED_CALL(memor.cmp, MemoriaCfg, .src = tok, .other = cands[c].name, .bytes = tlen) == 0)
        {
            return c;
        }
    }
    return -1;
}

// RFC 4253 §7.1: the chosen algorithm is the first name on the name-list of the CLIENT that the server also supports.
// The preference of the CLIENT decides, and not that of this end. Two peers with different preference orders must still
// converge. Thus the rule follows the order of the client.
//
// Go through the comma-separated list of the client in order. For each name, take the first available server candidate
// that matches. The order that THIS END advertises in KEXINIT moves a client with no strong preference to the preferred
// algorithm.
//
// Returns the position of the selected entry in the list of the client, or -1 when nothing matched. RFC 4253 sec 7.1
// calls the position the guess. A client guesses with its first algorithm. Thus a match at 0 means that it guessed
// correctly.
static int negotiate_alg(const uint8_t *peer_list, uint32_t nlen, const AlgCand *cands, int n, int *out,
                         embed_bool as_client)
{
    // As the client the list to iterate is ours, in the order we advertised it, and the peer's is
    // the membership test. As the server the two swap.
    if (as_client)
    {
        for (int c = 0; c < n; c++)
        {
            if (cands[c].avail && namelist_contains(peer_list, nlen, cands[c].name))
            {
                *out = cands[c].tag;
                return c;
            }
        }
        return -1;
    }

    uint32_t start = 0;
    int idx = 0;
    for (uint32_t i = 0; i <= nlen; i++)
    {
        if (i == nlen || peer_list[i] == ',')
        {
            int c = cand_match(peer_list + start, i - start, cands, n);
            if (c >= 0)
            {
                *out = cands[c].tag;
                return idx;
            }
            start = i + 1;
            idx++;
        }
    }
    return -1;
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

void ssh_transport_init(uint8_t i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    uint8_t *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), i);
    uint8_t *base = ssh_ptr;
    if (base == NULL)
    {
        return;
    }

    // The session's buffers, at their offsets in the connection's storage.
    SshSession *s = &ssh_sess[i];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0, .bytes = sizeof(*s));
    s->v_c = (char *)(base + SSH_OFF_V_C);
    s->v_s = (char *)(base + SSH_OFF_V_S);
    s->ident_buf = base + SSH_OFF_IDENT;
    s->i_c = base + SSH_OFF_I_C;
    s->i_s = base + SSH_OFF_I_S;
    s->cpub = base + SSH_OFF_CPUB;
    s->session_id = base + SSH_OFF_SESSION_ID;
    s->ecdh_sk = base + SSH_OFF_ECDH_SK;
    s->ecdh_pk = base + SSH_OFF_ECDH_PK;
    PhaseMachineV.reset_args.i = i;
    PhaseMachine.reset(protocore_ssh_transport_span());
    s->kex_active = EMBED_TRUE; // the first exchange runs from the time that the connection opens

    // Both key epochs, one stride apart; epoch_in / epoch_out select which one a site reads.
    for (uint8_t e = 0; e < 2u; e++)
    {
        SshKeyMat *km = &ssh_keys[i][e];
        uint8_t *k = base + SSH_OFF_EPOCH_0 + ((size_t)e * SSH_EPOCH_STRIDE);
        km->gcm_ctx_c2s = k + SSH_OFF_GCM_C2S;
        km->gcm_ctx_s2c = k + SSH_OFF_GCM_S2C;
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
    dh->y = (protocore_bignum *)(base + SSH_OFF_DH_Y);
    dh->f = (protocore_bignum *)(base + SSH_OFF_DH_F);
    dh->K = (protocore_bignum *)(base + SSH_OFF_DH_K);
}

// ---------------------------------------------------------------------------
// Identification string exchange (RFC 4253 §4.2)
// ---------------------------------------------------------------------------

void protocore_ssh_transport_send_ident(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
    uint8_t *out = SshTransportV.out_args.out;
    size_t *out_len = &SshTransportV.out_args.out_len;
    const size_t cap = SshTransportV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    SshSession *s = &ssh_sess[i];

    // Which string is ours, and which of the two H terms holds it.
    const char *ours = SSH_SERVER_VERSION;
    size_t vlen = sizeof(SSH_SERVER_VERSION) - 1;
    char *kept = s->v_s;
    uint16_t *kept_len = &s->v_s_len;
    if (ssh_pkt[i].is_client)
    {
        ours = SSH_CLIENT_VERSION;
        vlen = sizeof(SSH_CLIENT_VERSION) - 1;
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
    *kept_len = (uint16_t)vlen;
    SshTransportV.i32 = 0;
    return;
}

// SSH-protoversion-softwareversion: the protoversion runs from past "SSH-" to the next '-'.
// RFC 4253 sec 4.2 fixes it at "2.0"; sec 5.1 makes a server's "1.99" identical to "2.0" here.
static embed_bool ident_protoversion_ok(const uint8_t *line, uint16_t n)
{
    uint16_t p = 4;
    while (p < n && line[p] != '-')
    {
        p++;
    }
    if (p >= n)
    {
        return EMBED_FALSE; // no '-' closing the protoversion
    }
    const uint16_t vlen = (uint16_t)(p - 4);
    return (vlen == 3 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = line + 4, .other = "2.0", .bytes = 3) == 0) ||
           (vlen == 4 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = line + 4, .other = "1.99", .bytes = 4) == 0);
}

void protocore_ssh_transport_recv_ident(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
    const uint8_t *data = SshTransportV.pkt.data;
    const size_t len = SshTransportV.pkt.len;
    size_t *consumed = &SshTransportV.pkt.consumed;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    SshSession *s = &ssh_sess[i];

    // The peer's string is the H term this role does not send.
    char *theirs = s->v_c;
    uint16_t *theirs_len = &s->v_c_len;
    if (ssh_pkt[i].is_client)
    {
        theirs = s->v_s;
        theirs_len = &s->v_s_len;
    }

    size_t k = 0;
    while (k < len)
    {
        uint8_t c = data[k++];
        // RFC 4253 sec 4.2 forbids the null character in the identification string.
        if (c == '\0')
        {
            SshTransportV.i32 = -1;
            return;
        }
        if (c == '\n')
        {
            // End of a line. Strip a CR at its end, if there is one.
            uint16_t n = s->ident_len;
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

void protocore_ssh_transport_kexinit_build(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
    uint8_t *payload = SshTransportV.out_args.out;
    size_t *len = &SshTransportV.out_args.out_len;
    const size_t cap = SshTransportV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    SshSession *s = &ssh_sess[i];
    const embed_bool as_client = ssh_pkt[i].is_client;

    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = payload, .cap = cap);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_KEXINIT);

    uint8_t cookie[16];
    RngV.fill_args.out = cookie;
    RngV.fill_args.len = sizeof(cookie);
    Rng.fill(protocore_rng_span());
    EMBED_CALL(byteio.raw, OctetusCfg, .write_span = &w, .src = (const uint8_t *)cookie, .bytes = sizeof(cookie));

    char kexlist[SSH_KEXLIST_BUF];
    // All four host-key algs = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256" is 57 chars + NUL. A smaller
    // buffer drops rsa-sha2-256 with no message, when all three key types are in use.
    char hklist[SSH_HKLIST_BUF];
    build_kex_list(kexlist, sizeof(kexlist), as_client);
    build_hostkey_list(hklist, sizeof(hklist), as_client);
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

    // Retain a copy for the exchange hash: ours is I_C as the client, I_S as the server.
    uint8_t *kept = s->i_s;
    uint16_t *kept_len = &s->i_s_len;
    size_t kept_cap = PROTOCORE_SSH_I_S_MAX;
    if (as_client)
    {
        kept = s->i_c;
        kept_len = &s->i_c_len;
        kept_cap = PROTOCORE_SSH_I_C_MAX;
    }
    if (w.pos > kept_cap)
    {
        SshTransportV.i32 = -1;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = kept, .src = payload, .bytes = w.pos);
    *kept_len = (uint16_t)w.pos;

    *len = w.pos;
    SshTransportV.i32 = 0;
    return;
}

// A KEXINIT name-list is an RFC 4251 sec 5 string holding comma-separated names. Thus reading one is
// protocore_ssh_read_string_at(). What makes it a name-list is what negotiate_alg()/namelist_contains() do with it.

// Negotiate the key-exchange method from the kex_algorithms name-list of the client, in the preference order of this
// end. The PQC hybrid is first when it is on, and the RSA group is first with prefer_rsa. false = no mutual method.
static int negotiate_kex(const uint8_t *list, uint32_t nlen, SshKexAlg *out, embed_bool as_client)
{
    AlgCand kc[6];
    int nk = 0;
#if PROTOCORE_ENABLE_PQC_KEX
    kc[nk++] = (AlgCand){KEX_MLKEM768, SSH_KEX_MLKEM768_X25519, EMBED_TRUE}; // hybrid first (PQC-preferred)
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    kc[nk++] = (AlgCand){KEX_SNTRUP761, SSH_KEX_SNTRUP761_X25519, EMBED_TRUE}; // OpenSSH's other PQC default
#endif
    // A build of hybrids only has no classical candidate. Thus a list with no hybrid finds no method.
#if !PROTOCORE_SSH_KEX_HYBRID_ONLY
    if (SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa)
    {
        kc[nk++] = (AlgCand){KEX_DH, SSH_KEX_DH_GROUP14, EMBED_TRUE};
        kc[nk++] = (AlgCand){KEX_ECDH_NISTP256, SSH_KEX_ECDH_NISTP256, EMBED_TRUE};
        kc[nk++] = (AlgCand){KEX_C25519, SSH_KEX_CURVE25519, EMBED_TRUE};
        kc[nk++] = (AlgCand){KEX_C25519_LIBSSH, SSH_KEX_CURVE25519, EMBED_TRUE};
    }
    else
    {
        kc[nk++] = (AlgCand){KEX_C25519, SSH_KEX_CURVE25519, EMBED_TRUE};
        kc[nk++] = (AlgCand){KEX_C25519_LIBSSH, SSH_KEX_CURVE25519, EMBED_TRUE};
        kc[nk++] = (AlgCand){KEX_ECDH_NISTP256, SSH_KEX_ECDH_NISTP256, EMBED_TRUE};
        kc[nk++] = (AlgCand){KEX_DH, SSH_KEX_DH_GROUP14, EMBED_TRUE};
    }
#endif
    int tag = 0;
    int idx = negotiate_alg(list, nlen, kc, nk, &tag, as_client);
    if (idx < 0)
    {
        return -1;
    }
    // Explicit cast reads the tag as the enumerator it is: each candidate carries one SshKexAlg
    *out = (SshKexAlg)tag;
    return idx;
}

// Negotiate the host-key algorithm, only for keys that this end holds. The names rsa-sha2-512/256 share the one RSA key
// (RFC 8332), and ecdsa-sha2-nistp256 is a distinct P-256 key. false = no mutual algorithm.
static int negotiate_hostkey(const uint8_t *list, uint32_t nlen, SshHostkeyAlg *out, embed_bool as_client)
{
    embed_bool rsa = hostkey_rsa_available();
    embed_bool ed = protocore_ssh_hostkey_ed25519_available();
    embed_bool ec = protocore_ssh_hostkey_ecdsa_available();
    if (as_client)
    {
        rsa = EMBED_TRUE;
        ed = EMBED_TRUE;
        ec = EMBED_TRUE;
    }
    AlgCand hc[4];
    if (SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->prefer_rsa)
    {
        hc[0] = (AlgCand){HOSTKEY_RSA_SHA512, SSH_HOSTKEY_RSA_SHA512, rsa};
        hc[1] = (AlgCand){HOSTKEY_RSA_SHA256, SSH_HOSTKEY_RSA_SHA256, rsa};
        hc[2] = (AlgCand){HOSTKEY_ECDSA, SSH_HOSTKEY_ECDSA_NISTP256, ec};
        hc[3] = (AlgCand){HOSTKEY_ED, SSH_HOSTKEY_ED25519, ed};
    }
    else
    {
        hc[0] = (AlgCand){HOSTKEY_ED, SSH_HOSTKEY_ED25519, ed};
        hc[1] = (AlgCand){HOSTKEY_ECDSA, SSH_HOSTKEY_ECDSA_NISTP256, ec};
        hc[2] = (AlgCand){HOSTKEY_RSA_SHA512, SSH_HOSTKEY_RSA_SHA512, rsa};
        hc[3] = (AlgCand){HOSTKEY_RSA_SHA256, SSH_HOSTKEY_RSA_SHA256, rsa};
    }
    int tag = 0;
    int idx = negotiate_alg(list, nlen, hc, 4, &tag, as_client);
    if (idx < 0)
    {
        return -1;
    }
    // Explicit cast reads the tag as the enumerator it is: each candidate carries one SshHostkeyAlg
    *out = (SshHostkeyAlg)tag;
    return idx;
}

void protocore_ssh_transport_kexinit_parse(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
    const uint8_t *payload = SshTransportV.pkt.payload;
    const size_t len = SshTransportV.pkt.len;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    SshSession *s = &ssh_sess[i];

    if (len < 1 + 16 || payload[0] != SSH_MSG_KEXINIT)
    {
        SshTransportV.i32 = -1;
        return;
    }

    // RFC 4253 sec 9: an exchange starts only when one is not already running. Between our KEXINIT and NEWKEYS one is,
    // and before the identification strings none can. Thus this end refuses a KEXINIT that arrives in those phases, and
    // keeps the state in flight.
    PhaseMachineV.admits_kexinit_args.i = i;
    PhaseMachine.admits_kexinit(work);
    if (!PhaseMachineV.ok)
    {
        SshTransportV.i32 = -1;
        return;
    }
    ssh_sess[i].kex_active = EMBED_TRUE; // an exchange is running from here to NEWKEYS
    const embed_bool as_client = ssh_pkt[i].is_client;

    // Retain a copy as I_C for the exchange hash.
    uint8_t *peer = s->i_c;
    uint16_t *peer_len = &s->i_c_len;
    size_t peer_cap = PROTOCORE_SSH_I_C_MAX;
    if (as_client)
    {
        peer = s->i_s;
        peer_len = &s->i_s_len;
        peer_cap = PROTOCORE_SSH_I_S_MAX;
    }
    if (len > peer_cap)
    {
        SshTransportV.i32 = -1;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = peer, .src = payload, .bytes = len);
    *peer_len = (uint16_t)len;

    size_t off = 1 + 16; // skip msg type + 16-byte cookie

    const uint8_t *list;
    uint32_t nlen;

    // kex_algorithms: negotiate the KEX method by the CLIENT's preference (RFC 4253 §7.1).
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    // RFC 8308 sec 2.2 lets a server send SSH_MSG_EXT_INFO after an 'ext-info-c', and a client after an 'ext-info-s'.
    // The indicator is that of the role of the peer. That role is the opposite of the role of this end.
    const char *extension_text = Extension.info_indicator(work, !as_client);
    s->ext_info_enabled = namelist_contains(list, nlen, extension_text);
    // sec 7.1: "The first algorithm in each name-list MUST be the preferred (guessed) algorithm."
    const uint8_t *peer_kex_first = list;
    const uint32_t peer_kex_first_len = namelist_first_len(list, nlen);
    const int kex_idx = negotiate_kex(list, nlen, &s->kex_alg, as_client);
    if (kex_idx < 0)
    {
        SshTransportV.i32 = -1;
        return; // no mutual KEX
    }
    // server_host_key_algorithms: negotiate, restricted to keys we actually hold.
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    const uint8_t *peer_hk_first = list;
    const uint32_t peer_hk_first_len = namelist_first_len(list, nlen);
    const int hostkey_idx = negotiate_hostkey(list, nlen, &s->hostkey_alg, as_client);
    if (hostkey_idx < 0)
    {
        SshTransportV.i32 = -1;
        return; // no mutual host-key algorithm
    }
    // encryption c2s / s2c: negotiate chacha20-poly1305@openssh.com or aes256-gcm@openssh.com (both
    // AEADs) or aes256-ctr, in that preference order.
    const AlgCand cc[3] = {{"chacha20-poly1305@openssh.com", SSH_CIPHER_CHACHA20POLY1305, EMBED_TRUE},
                           {ALG_CIPHER_GCM, SSH_CIPHER_AES256GCM, EMBED_TRUE},
                           {ALG_CIPHER, SSH_CIPHER_AES256CTR, EMBED_TRUE}};
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    int c2s = 0;
    int s2c = 0;
    if (negotiate_alg(list, nlen, cc, 3, &c2s, as_client) < 0)
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (negotiate_alg(list, nlen, cc, 3, &s2c, as_client) < 0)
    {
        SshTransportV.i32 = -1;
        return;
    }
    s->cipher_alg_c2s = (uint8_t)c2s;
    s->cipher_alg_s2c = (uint8_t)s2c;
    // mac c2s / s2c: negotiated only for aes256-ctr (both AEAD ciphers carry their own MAC). Prefer
    // the encrypt-then-MAC variants (OpenSSH's default), require the same MAC both directions.
    const AlgCand mc[4] = {{"hmac-sha2-256-etm@openssh.com", SSH_MAC_HMAC_SHA256_ETM, EMBED_TRUE},
                           {"hmac-sha2-512-etm@openssh.com", SSH_MAC_HMAC_SHA512_ETM, EMBED_TRUE},
                           {ALG_MAC, SSH_MAC_HMAC_SHA256, EMBED_TRUE},
                           {"hmac-sha2-512", SSH_MAC_HMAC_SHA512, EMBED_TRUE}};
    // The negotiation selects a MAC only for the direction that runs aes256-ctr. Both AEAD ciphers carry their own.
    embed_bool need_mac_c2s = (s->cipher_alg_c2s == SSH_CIPHER_AES256CTR);
    embed_bool need_mac_s2c = (s->cipher_alg_s2c == SSH_CIPHER_AES256CTR);
    int m_c2s = SSH_MAC_HMAC_SHA256;
    int m_s2c = SSH_MAC_HMAC_SHA256;
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (need_mac_c2s && negotiate_alg(list, nlen, mc, 4, &m_c2s, as_client) < 0)
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (need_mac_s2c && negotiate_alg(list, nlen, mc, 4, &m_s2c, as_client) < 0)
    {
        SshTransportV.i32 = -1;
        return;
    }
    s->mac_alg_c2s = (uint8_t)m_c2s;
    s->mac_alg_s2c = (uint8_t)m_s2c;
    // compression c2s + s2c: negotiate zlib@openssh.com > zlib > none per direction. c2s: the client
    // compresses, we inflate (ssh_inflate); s2c: we compress, the client inflates (ssh_zlib).
#if PROTOCORE_ENABLE_SSH_ZLIB
    {
        const AlgCand compc[3] = {{"zlib@openssh.com", SSH_COMP_ZLIB_DELAYED, EMBED_TRUE},
                                  {"zlib", SSH_COMP_ZLIB, EMBED_TRUE},
                                  {"none", SSH_COMP_NONE, EMBED_TRUE}};
        int comp = 0;
        if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen) ||
            negotiate_alg(list, nlen, compc, 3, &comp, as_client) < 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        // Comp names its two streams from the server: c2s inflates what arrives, and s2c deflates what goes out. At the
        // client, the client-to-server list is thus the one of the stream that goes out.
        if (as_client)
        {
            Comp.set_s2c(protocore_ssh_comp_span(), i, comp);
        }
        else
        {
            Comp.set_c2s(protocore_ssh_comp_span(), i, comp);
        }
        if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen) ||
            negotiate_alg(list, nlen, compc, 3, &comp, as_client) < 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        if (as_client)
        {
            Comp.set_c2s(protocore_ssh_comp_span(), i, comp);
        }
        else
        {
            Comp.set_s2c(protocore_ssh_comp_span(), i, comp);
        }
    }
#else
    // Both directions must offer "none" (no compression built in).
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen) || !namelist_contains(list, nlen, ALG_COMP))
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen) || !namelist_contains(list, nlen, ALG_COMP))
    {
        SshTransportV.i32 = -1;
        return;
    }
#endif

    // Two language name-lists (RFC 4253 sec 7.1, ignored), then the guess flag and the reserved uint32.
    // Each read advances off. Thus these are the first list and then the second.
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (!protocore_ssh_read_string_at(payload, len, &off, &list, &nlen))
    {
        SshTransportV.i32 = -1;
        return;
    }
    if (off + 1 + 4 > len)
    {
        SshTransportV.i32 = -1;
        return;
    }
    // RFC 4253 sec 7.1 requires the use of the algorithm when both sides make the same guess. When the guess of the
    // other party is wrong, and this field is TRUE, the receiver must ignore the next packet. The guess is the first
    // kex and host-key algorithm of each side. Thus the guess is correct only when the first names of the peer are also
    // the first names of this end. A negotiation that selects the names of the peer is not sufficient.
    const embed_bool guessed = payload[off] != 0;
    s->drop_guessed_kex_pkt =
        guessed && !same_guess(peer_kex_first, peer_kex_first_len, peer_hk_first, peer_hk_first_len, as_client);
    (void)kex_idx;
    (void)hostkey_idx;

    PhaseMachineV.kexinit_done_args.i = i;
    PhaseMachine.kexinit_done(work);
    SshTransportV.i32 = 0;
    return;
}
// ---------------------------------------------------------------------------
// Exchange hash H (RFC 4253 §8) - streamed into the negotiated KEX hash (SHA-256 or SHA-512 via
// SshKexHash), no large buffer.
// ---------------------------------------------------------------------------

// The exchange hash runs in the crypto_work of the connection, which spans PROTOCORE_CRYPTO_BORROW_MAX.
static_assert(PROTOCORE_SSH_KEXHASH_BORROW <= PROTOCORE_CRYPTO_BORROW_MAX,
              "the slot's crypto_work is short of one exchange-hash digest - raise "
              "PROTOCORE_CRYPTO_BORROW_MAX in protocore_config.h");

// Absorb @p len bytes of @p data into the digest running in @p work.
static void hash_bytes(uint8_t *work, const uint8_t *data, size_t len)
{
    SshKexHashV.update_args.data = data;
    SshKexHashV.update_args.len = len;
    SshKexHash.update(work);
}

// Hash a 4-byte big-endian length prefix.
static void hash_u32(uint8_t *work, uint32_t v)
{
    uint8_t b[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    hash_bytes(work, b, 4);
}

// Hash an SSH string: uint32 length + raw bytes.
static void hash_string(uint8_t *work, const uint8_t *data, size_t len)
{
    hash_u32(work, (uint32_t)len);
    hash_bytes(work, data, len);
}

// Hash an SSH mpint from a fixed-width big-endian integer. Strip the leading zero bytes. Add a 0x00 in front of a value
// whose top bit is 1, to keep it positive.
static void hash_mpint(uint8_t *work, const uint8_t *be, size_t len)
{
    size_t off = 0;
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
    uint32_t mlen = (uint32_t)(len - off);
    if (pad)
    {
        mlen++;
    }
    hash_u32(work, mlen);
    if (pad)
    {
        uint8_t zero = 0;
        hash_bytes(work, &zero, 1);
    }
    hash_bytes(work, be + off, len - off);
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
// encoding. @p out holds SSH_KEXHASH_MAX_LEN. The call writes the exchange-hash length (32 or 64) to @p out_len, and @p
// is512 (the hash of the negotiated KEX) selects it. Returns 0, or -1 on a bad connection index.
void protocore_ssh_transport_exchange_hash(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
    const embed_bool pub_is_string = SshTransportV.kexhash.pub_is_string;
    const uint8_t *cpub = SshTransportV.kexhash.cpub;
    const size_t cpub_len = SshTransportV.kexhash.cpub_len;
    const uint8_t *spub = SshTransportV.kexhash.spub;
    const size_t spub_len = SshTransportV.kexhash.spub_len;
    const uint8_t *k_be = SshTransportV.kexhash.k_be;
    const size_t k_len = SshTransportV.kexhash.k_len;
    const uint8_t *ks = SshTransportV.kexhash.ks;
    const size_t ks_len = SshTransportV.kexhash.ks_len;
    uint8_t *out = SshTransportV.kexhash.hash;
    size_t *out_len = &SshTransportV.kexhash.hash_len;
    const embed_bool k_is_string = SshTransportV.kexhash.k_is_string;
    const embed_bool is512 = SshTransportV.kexhash.is512;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    const SshSession *s = &ssh_sess[i];
    if (!ssh_pkt_slot_storage(&ssh_pkt[i]))
    {
        SshTransportV.i32 = -1;
        return;
    }

    uint8_t *hash_work = ssh_pkt[i].crypto_work;
    SshKexHashV.init_args.is512 = is512;
    SshKexHash.init(hash_work);
    hash_string(hash_work, (const uint8_t *)s->v_c, s->v_c_len); // V_C
    hash_string(hash_work, (const uint8_t *)s->v_s, s->v_s_len); // V_S
    hash_string(hash_work, s->i_c, s->i_c_len);                  // I_C
    hash_string(hash_work, s->i_s, s->i_s_len);                  // I_S
    hash_string(hash_work, ks, ks_len);                          // K_S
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
    SshTransportV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// Host key validator (RFC 4253 §6.6 key and signature encodings)
// ---------------------------------------------------------------------------

// Parse an "ssh-rsa" public-key blob: string("ssh-rsa") mpint(e) mpint(n).
static embed_bool parse_rsa_pubkey(const uint8_t *blob, uint32_t blen, uint8_t *n_be, uint8_t *e_be)
{
    size_t off = 0;
    const uint8_t *type;
    uint32_t type_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &type, &type_len))
    {
        return EMBED_FALSE;
    }
    if (type_len != 7 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "ssh-rsa", .bytes = 7) != 0)
    {
        return EMBED_FALSE;
    }
    const uint8_t *e_mp;
    uint32_t e_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &e_mp, &e_len) ||
        !protocore_ssh_mpint_fixed(e_mp, e_len, e_be, 4))
    {
        return EMBED_FALSE;
    }
    const uint8_t *n_mp;
    uint32_t n_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &n_mp, &n_len) ||
        !protocore_ssh_mpint_fixed(n_mp, n_len, n_be, PROTOCORE_RSA_KEY_BYTES))
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Parse an "ssh-ed25519" public-key blob: string("ssh-ed25519") string(pub32). (RFC 8709 §4)
static embed_bool parse_ed25519_pubkey(const uint8_t *blob, uint32_t blen, uint8_t *pub)
{
    size_t off = 0;
    const uint8_t *type;
    uint32_t type_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &type, &type_len))
    {
        return EMBED_FALSE;
    }
    if (type_len != 11 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "ssh-ed25519", .bytes = 11) != 0)
    {
        return EMBED_FALSE;
    }
    const uint8_t *pk;
    uint32_t pk_len;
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
static embed_bool parse_ecdsa_pubkey(const uint8_t *blob, uint32_t blen, uint8_t *pub)
{
    size_t off = 0;
    const uint8_t *type;
    uint32_t type_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &type, &type_len))
    {
        return EMBED_FALSE;
    }
    if (type_len != 19 ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = type, .other = "ecdsa-sha2-nistp256", .bytes = 19) != 0)
    {
        return EMBED_FALSE;
    }
    const uint8_t *curve;
    uint32_t curve_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &curve, &curve_len))
    {
        return EMBED_FALSE;
    }
    if (curve_len != 8 || EMBED_CALL(memor.cmp, MemoriaCfg, .src = curve, .other = "nistp256", .bytes = 8) != 0)
    {
        return EMBED_FALSE;
    }
    const uint8_t *q;
    uint32_t q_len;
    if (!protocore_ssh_read_string_at(blob, blen, &off, &q, &q_len))
    {
        return EMBED_FALSE;
    }
    if (q_len != PROTOCORE_ECDSA_P256_PUB_LEN || q[0] != 0x04) // uncompressed point only
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = pub, .src = q, .bytes = PROTOCORE_ECDSA_P256_PUB_LEN);
    return EMBED_TRUE;
}

// Parse an ECDSA signature blob (RFC 5656 §3.1.2): mpint(r) || mpint(s) -> raw r || s (32 + 32).
static embed_bool parse_ecdsa_sig(const uint8_t *sig, uint32_t slen, uint8_t *out)
{
    size_t off = 0;
    const uint8_t *r;
    const uint8_t *s;
    uint32_t r_len;
    uint32_t s_len;
    if (!protocore_ssh_read_string_at(sig, slen, &off, &r, &r_len) ||
        !protocore_ssh_read_string_at(sig, slen, &off, &s, &s_len))
    {
        return EMBED_FALSE;
    }
    return protocore_ssh_mpint_fixed(r, r_len, out, PROTOCORE_ECDSA_P256_COORD_LEN) &&
           protocore_ssh_mpint_fixed(s, s_len, out + PROTOCORE_ECDSA_P256_COORD_LEN, PROTOCORE_ECDSA_P256_COORD_LEN);
}

embed_bool ssh_hostkey_verify(uint8_t i, const uint8_t *ks, size_t ks_len, const uint8_t *sig, size_t sig_len,
                              const uint8_t *h, size_t h_len)
{
    if (i >= MAX_SSH_CONNS || !ssh_pkt_slot_storage(&ssh_pkt[i]))
    {
        return EMBED_FALSE;
    }
    // The signature is string(algorithm) || string(raw) (RFC 4253 §6.6); the raw bytes are what the
    // algorithm verifies.
    size_t soff = 0;
    const uint8_t *stype;
    uint32_t stype_len;
    const uint8_t *raw;
    uint32_t raw_len;
    if (!protocore_ssh_read_string_at(sig, (uint32_t)sig_len, &soff, &stype, &stype_len) ||
        !protocore_ssh_read_string_at(sig, (uint32_t)sig_len, &soff, &raw, &raw_len))
    {
        return EMBED_FALSE;
    }

    // The key material goes in the arena, and not on the worker stack. This runs at the deepest point of the handshake,
    // under the curve and bignum paths.
    mmgr_span n_be = EMBED_CALL(spat.from, SpatiumCfg,
                                .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_RSA_KEY_BYTES,
                                                                                               protocore_plain_owner()),
                                .cap = PROTOCORE_RSA_KEY_BYTES);
    mmgr_span e_be = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(4, protocore_plain_owner()), .cap = 4);
    mmgr_span pub = EMBED_CALL(spat.from, SpatiumCfg,
                               .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(
                                   PROTOCORE_ECDSA_P256_PUB_LEN, protocore_plain_owner()),
                               .cap = PROTOCORE_ECDSA_P256_PUB_LEN);
    mmgr_span ec_sig = EMBED_CALL(spat.from, SpatiumCfg,
                                  .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(
                                      PROTOCORE_ECDSA_P256_SIG_LEN, protocore_plain_owner()),
                                  .cap = PROTOCORE_ECDSA_P256_SIG_LEN);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = n_be) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = e_be) ||
        !EMBED_CALL(spat.ok, SpatiumCfg, .span = pub) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = ec_sig))
    {
        protocore_plain_guard()->buf_release(ec_sig.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
        return EMBED_FALSE;
    }

    uint8_t *work = ssh_pkt[i].crypto_work;
    embed_bool ok = EMBED_FALSE;
    switch (ssh_sess[i].hostkey_alg)
    {
    case SSH_HOSTKEY_ED25519:
        ok = parse_ed25519_pubkey(ks, (uint32_t)ks_len, pub.buf) && raw_len == 64 &&
             Ed25519.verify(work, pub.buf, h, h_len, raw);
        break;
    case SSH_HOSTKEY_ECDSA_NISTP256:
        ok = parse_ecdsa_pubkey(ks, (uint32_t)ks_len, pub.buf) && parse_ecdsa_sig(raw, raw_len, ec_sig.buf) &&
             Ecdsa.verify(work, pub.buf, h, h_len, ec_sig.buf);
        break;
    case SSH_HOSTKEY_RSA_SHA256:
    case SSH_HOSTKEY_RSA_SHA512: {
        // RFC 8332: the signature hash comes from the negotiated algorithm name, and not from the key blob.
        protocore_rsa_hash rh = PROTOCORE_RSA_HASH_SHA256;
        if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_RSA_SHA512)
        {
            rh = PROTOCORE_RSA_HASH_SHA512;
        }
        ok = parse_rsa_pubkey(ks, (uint32_t)ks_len, n_be.buf, e_be.buf);
        if (ok)
        {
            RsaV.verify_args.n = n_be.buf;
            RsaV.verify_args.e = e_be.buf;
            RsaV.verify_args.msg = h;
            RsaV.verify_args.msg_len = h_len;
            RsaV.verify_args.sig = raw;
            RsaV.verify_args.sig_len = raw_len;
            RsaV.verify_args.hash = rh;
            Rsa.verify(work);
            ok = RsaV.ok;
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

int ssh_kexdh_parse_init(const uint8_t *payload, size_t len, uint8_t e_be[256])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }

    uint32_t n = ((uint32_t)payload[1] << 24) | ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 8) |
                 (uint32_t)payload[4];
    // The peer gives n. The sum 5 + n can wrap where size_t has 32 bits, and the difference cannot.
    if (n > len - 5u)
    {
        return -1;
    }

    const uint8_t *m = payload + 5;
    size_t off = 0;
    while (off < n && m[off] == 0) // strip sign/leading-zero bytes
    {
        off++;
    }
    size_t vlen = n - off;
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
static int parse_ecdh_init(const uint8_t *payload, size_t len, uint8_t qc[32])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    uint32_t n = ((uint32_t)payload[1] << 24) | ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 8) |
                 (uint32_t)payload[4];
    if (n != 32 || (size_t)5 + n > len)
    {
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc, .src = payload + 5, .bytes = 32);
    return 0;
}

// Parse SSH_MSG_KEX_ECDH_INIT for ecdh-sha2-nistp256 (RFC 5656 §4): byte(30) || string(Q_C),
// where Q_C is the 65-byte uncompressed client point 0x04 || X || Y.
static int parse_ecdh_init_p256(const uint8_t *payload, size_t len, uint8_t qc[PROTOCORE_ECDSA_P256_PUB_LEN])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    uint32_t n = ((uint32_t)payload[1] << 24) | ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 8) |
                 (uint32_t)payload[4];
    if (n != PROTOCORE_ECDSA_P256_PUB_LEN || (size_t)5 + n > len)
    {
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc, .src = payload + 5, .bytes = PROTOCORE_ECDSA_P256_PUB_LEN);
    return 0;
}

// Encode the server host-key blob K_S for the negotiated host-key algorithm.
//
// ```
//   rsa-sha2-256/512     → "ssh-rsa" blob (ssh_rsa_encode_pubkey)
//   ssh-ed25519          → string("ssh-ed25519") || string(pub32)          (RFC 8709 §4)
//   ecdsa-sha2-nistp256  → string(name) || string("nistp256") || string(Q) (RFC 5656 §3.1)
// ```
static int encode_hostkey(uint8_t i, uint8_t *ks, size_t *ks_len, size_t cap)
{
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ED25519)
    {
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = ks, .cap = cap);
        protocore_ssh_wr_str(&w, (const uint8_t *)HOSTKEY_ED, sizeof(HOSTKEY_ED) - 1);
        protocore_ssh_wr_str(&w, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_pub, 32);
        if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
        {
            return -1;
        }
        *ks_len = w.pos;
        return 0;
    }
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ECDSA_NISTP256)
    {
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = ks, .cap = cap);
        protocore_ssh_wr_str(&w, (const uint8_t *)HOSTKEY_ECDSA, sizeof(HOSTKEY_ECDSA) - 1);
        protocore_ssh_wr_str(&w, (const uint8_t *)"nistp256", 8); // RFC 5656 curve identifier
        protocore_ssh_wr_str(&w, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_pub,
                             PROTOCORE_ECDSA_P256_PUB_LEN);
        if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
        {
            return -1;
        }
        *ks_len = w.pos;
        return 0;
    }
    SshRsaV.encode_pubkey_args.out = ks;
    SshRsaV.encode_pubkey_args.out_len = ks_len;
    SshRsaV.encode_pubkey_args.out_cap = cap;
    SshRsa.encode_pubkey(protocore_ssh_rsa_span());
    return SshRsaV.n;
}

// Sign the exchange hash H with the negotiated host key. Writes the raw signature (no
// SSH framing) plus its algorithm name; the caller wraps it as the signature blob.
static int sign_hash(uint8_t i, const uint8_t *H, size_t h_len, uint8_t *sig, size_t *sig_len, size_t sig_cap,
                     const char **sig_name)
{
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ED25519)
    {
        if (sig_cap < 64 || !ssh_pkt_slot_storage(&ssh_pkt[i]))
        {
            return -1;
        }
        Ed25519.sign(ssh_pkt[i].crypto_work, SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ed_seed, H, h_len, sig);
        *sig_len = 64;
        *sig_name = HOSTKEY_ED; // "ssh-ed25519"
        return 0;
    }
    if (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_ECDSA_NISTP256)
    {
        uint8_t raw[PROTOCORE_ECDSA_P256_SIG_LEN]; // r || s (32 + 32)
        if (!ssh_pkt_slot_storage(&ssh_pkt[i]))
        {
            return -1;
        }
        embed_bool ecdsa_ok = Ecdsa.sign(ssh_pkt[i].crypto_work, H, h_len,
                                         SSH_TRANSPORT_CTX(protocore_ssh_transport_span())->ecdsa_priv, raw);
        if (!ecdsa_ok)
        {
            return -1;
        }
        // ECDSA signature blob is mpint(r) || mpint(s) (RFC 5656 §3.1.2).
        mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = sig, .cap = sig_cap);
        protocore_ssh_wr_mpint(&w, raw, PROTOCORE_ECDSA_P256_COORD_LEN);
        protocore_ssh_wr_mpint(&w, raw + PROTOCORE_ECDSA_P256_COORD_LEN, PROTOCORE_ECDSA_P256_COORD_LEN);
        if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
        {
            return -1;
        }
        *sig_len = w.pos;
        *sig_name = HOSTKEY_ECDSA; // "ecdsa-sha2-nistp256"
        return 0;
    }
    // rsa-sha2-512 and rsa-sha2-256 share the one "ssh-rsa" key; the negotiated
    // algorithm only chooses the signature hash (RFC 8332).
    const embed_bool is_sha512 = (ssh_sess[i].hostkey_alg == SSH_HOSTKEY_RSA_SHA512);
    protocore_rsa_hash rh = PROTOCORE_RSA_HASH_SHA256;
    if (is_sha512)
    {
        rh = PROTOCORE_RSA_HASH_SHA512;
    }
    if (!ssh_pkt_slot_storage(&ssh_pkt[i]))
    {
        return -1;
    }
    // Staged inside the guard. As the right operand of `||`, the signature does not run when the buffer of the caller
    // is already too small for it.
    if (sig_cap < PROTOCORE_RSA_SIG_BYTES)
    {
        return -1;
    }
    SshRsaV.sign_args.crypto_work = ssh_pkt[i].crypto_work;
    SshRsaV.sign_args.msg = H;
    SshRsaV.sign_args.msg_len = h_len;
    SshRsaV.sign_args.hash = rh;
    SshRsaV.sign_args.sig = sig;
    SshRsa.sign(protocore_ssh_rsa_span());
    if (SshRsaV.n != 0)
    {
        return -1;
    }
    *sig_len = PROTOCORE_RSA_SIG_BYTES;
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
static int build_kex_reply(uint8_t i, const uint8_t *ks, size_t ks_len, const uint8_t *spub, size_t spub_len,
                           const char *sig_name, const uint8_t *sig, size_t sig_len, uint8_t *out, size_t *out_len,
                           size_t cap)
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
    uint32_t nl = (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sig_name, .cap = w.cap);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = 4 + nl + 4 + (uint32_t)sig_len,
               .bytes = 4); // signature blob length
    protocore_ssh_wr_str(&w, (const uint8_t *)sig_name, nl);
    protocore_ssh_wr_str(&w, sig, sig_len);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return -1;
    }
    *out_len = w.pos;
    return 0;
}

void protocore_ssh_transport_kex_generate(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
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
        uint32_t kexgen_t0 = protocore_platform_micros();
#endif
        RngV.fill_args.out = ssh_sess[i].ecdh_sk;
        RngV.fill_args.len = 32;
        Rng.fill(protocore_rng_span());
        Curve25519V.x25519_base_args.scalar = ssh_sess[i].ecdh_sk;
        Curve25519V.x25519_base_args.out = ssh_sess[i].ecdh_pk;
        Curve25519.x25519_base(ssh_pkt[i].crypto_work);
#ifdef PROTOCORE_SSH_KEX_BENCH
        protocore_ssh_kex_bench.last_kexgen_us = (long long)(protocore_platform_micros() - kexgen_t0);
#endif
        SshTransportV.i32 = 0;
        return;
    }
    if (a == SSH_KEX_ECDH_NISTP256)
    {
        // P-256 ECDH ephemeral: a random scalar d in [1, n) stored in ecdh_sk. The call ssh_kexdh_handle derives the
        // 65-byte public point Q_S = d*G again, and thus the session needs no curve-specific field. Re-draw on the
        // negligible chance a raw 32-byte value is 0 or >= n (an invalid P-256 scalar).
        uint8_t qtmp[PROTOCORE_ECDSA_P256_PUB_LEN];
        for (int t = 0; t < 8; t++)
        { // hands back an invalid P-256 scalar, which no host build can provoke
            RngV.fill_args.out = ssh_sess[i].ecdh_sk;
            RngV.fill_args.len = 32;
            Rng.fill(protocore_rng_span());
            embed_bool ecdsa_ok = Ecdsa.pubkey(ssh_pkt[i].crypto_work, ssh_sess[i].ecdh_sk, qtmp);
            if (ecdsa_ok)
            {
                SshTransportV.i32 = 0;
                return; // valid scalar with a very high probability
            }
        }
        SshTransportV.i32 = -1;
        return;
    }
    SshTransportV.i32 = ssh_dh_generate(i);
}

#if PROTOCORE_ENABLE_PQC_KEX
// mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex). It takes the SSH_MSG_KEX_HYBRID_INIT of the client: byte
// 30 || string C_INIT, with C_INIT = ek(1184) || Q_C(32). It runs ML-KEM-Encaps to the key of the peer, and X25519
// against Q_C. It then combines K = SHA256(K_PQ || K_CL). Writes S_REPLY = ciphertext(1088) || Q_S(32) and the 32-byte
// shared secret. Returns 0, or -1 on a malformed C_INIT, bad ML-KEM key, or low-order point.
static int hybrid_mlkem_x25519(uint8_t i, const uint8_t *payload, size_t len, uint8_t s_reply[MLKEM768_CT_BYTES + 32],
                               uint8_t k_out[32])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    uint32_t n = ((uint32_t)payload[1] << 24) | ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 8) |
                 (uint32_t)payload[4];
    if (n != MLKEM768_EK_BYTES + 32 || (size_t)5 + n > len)
    {
        return -1;
    }
    const uint8_t *ek = payload + 5;                     // C_PK2: ML-KEM-768 encapsulation key
    const uint8_t *qc = payload + 5 + MLKEM768_EK_BYTES; // C_PK1: client X25519 public

    uint8_t m[32];
    RngV.fill_args.out = m;
    RngV.fill_args.len = sizeof(m);
    Rng.fill(protocore_rng_span());
    uint8_t k_pq[32];
    embed_bool ml_kem_ok = MlKem.encaps(ssh_pkt[i].crypto_work, ek, m, s_reply, k_pq); // ciphertext -> s_reply[0..1087]
    embed_bool ok = ml_kem_ok;
    mmgr_buf_zero(m, sizeof(m));
    if (!ok)
    {
        return -1; // malformed encapsulation key (FIPS 203 modulus check)
    }

    uint8_t k_cl[32];
    Curve25519V.x25519_args.scalar = ssh_sess[i].ecdh_sk;
    Curve25519V.x25519_args.point = qc;
    Curve25519V.x25519_args.out = k_cl;
    Curve25519.x25519(ssh_pkt[i].crypto_work);
    uint8_t zacc = 0;
    for (int b = 0; b < 32; b++)
    {
        zacc |= k_cl[b];
    }
    if (zacc == 0) // low-order X25519 point (RFC 7748 §6.1)
    {
        mmgr_buf_zero(k_pq, sizeof(k_pq));
        mmgr_buf_zero(k_cl, sizeof(k_cl));
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_reply + MLKEM768_CT_BYTES, .src = ssh_sess[i].ecdh_pk,
               .bytes = 32); // S_PK1: server X25519 public

    if (!ssh_pkt_slot_storage(&ssh_pkt[i]))
    {
        mmgr_buf_zero(k_pq, sizeof(k_pq));
        mmgr_buf_zero(k_cl, sizeof(k_cl));
        return -1;
    }
    uint8_t *hw = ssh_pkt[i].crypto_work;
    Sha256.init(hw);
    Sha256.update(hw, k_pq, sizeof(k_pq)); // K = SHA256(K_PQ || K_CL) (RFC 9370 concat combiner)
    Sha256.update(hw, k_cl, sizeof(k_cl));
    Sha256.final(hw, k_out);
    mmgr_buf_zero(k_pq, sizeof(k_pq));
    mmgr_buf_zero(k_cl, sizeof(k_cl));
    return 0;
}
#endif // PROTOCORE_ENABLE_PQC_KEX (ML-KEM hybrid)

#if PROTOCORE_ENABLE_SSH_SNTRUP761
// sntrup761x25519-sha512@openssh.com. It takes C_INIT: byte 30 || string, with string = sntrup761_pk(1158) || Q_C(32).
// It runs sntrup761-Encaps to the key of the peer, and X25519 against Q_C. It then combines K = SHA512(K_PQ || K_CL)
// (64 bytes). Writes S_REPLY = ciphertext(1039) || Q_S(32) and the 64-byte shared secret. Returns 0, or -1 on a
// malformed C_INIT or a low-order X25519 point.
static int hybrid_sntrup761_x25519(uint8_t *work, uint8_t i, const uint8_t *payload, size_t len,
                                   uint8_t s_reply[PROTOCORE_SNTRUP761_CT_BYTES + 32], uint8_t k_out[64])
{
    if (len < 1 + 4 || payload[0] != SSH_MSG_KEXDH_INIT)
    {
        return -1;
    }
    uint32_t n = ((uint32_t)payload[1] << 24) | ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 8) |
                 (uint32_t)payload[4];
    if (n != PROTOCORE_SNTRUP761_PK_BYTES + 32 || (size_t)5 + n > len)
    {
        return -1;
    }
    const uint8_t *pk = payload + 5;                                // C_PK2: sntrup761 public key
    const uint8_t *qc = payload + 5 + PROTOCORE_SNTRUP761_PK_BYTES; // C_PK1: client X25519 public

    uint8_t k_pq[PROTOCORE_SNTRUP761_SS_BYTES];
    Sntrup761.enc(work, pk, s_reply, k_pq); // ciphertext -> s_reply[0..1038]

    uint8_t k_cl[32];
    Curve25519V.x25519_args.scalar = ssh_sess[i].ecdh_sk;
    Curve25519V.x25519_args.point = qc;
    Curve25519V.x25519_args.out = k_cl;
    Curve25519.x25519(work);
    uint8_t zacc = 0;
    for (int b = 0; b < 32; b++)
    {
        zacc |= k_cl[b];
    }
    if (zacc == 0) // low-order X25519 point (RFC 7748 §6.1)
    {
        mmgr_buf_zero(k_pq, sizeof(k_pq));
        mmgr_buf_zero(k_cl, sizeof(k_cl));
        return -1;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_reply + PROTOCORE_SNTRUP761_CT_BYTES, .src = ssh_sess[i].ecdh_pk,
               .bytes = 32); // S_PK1: server X25519 public

    Sha512.init(work);
    Sha512.update(work, k_pq, sizeof(k_pq)); // K = SHA512(K_PQ || K_CL) (RFC 9370 concat combiner)
    Sha512.update(work, k_cl, sizeof(k_cl));
    Sha512.final(work, k_out);
    mmgr_buf_zero(k_pq, sizeof(k_pq));
    mmgr_buf_zero(k_cl, sizeof(k_cl));
    return 0;
}
#endif // PROTOCORE_ENABLE_SSH_SNTRUP761

void protocore_ssh_transport_kexdh_reply(const uint8_t *work)
{
    const uint8_t i = SshTransportV.slot;
    const uint8_t *payload = SshTransportV.pkt.payload;
    const size_t len = SshTransportV.pkt.len;
    uint8_t *reply_out = SshTransportV.out_args.out;
    size_t *reply_len = &SshTransportV.out_args.out_len;
    const size_t cap = SshTransportV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshTransportV.i32 = -1;
        return;
    }
    const SshSession *s = &ssh_sess[i];
#ifdef PROTOCORE_SSH_KEX_BENCH
    uint32_t kexreply_t0 = protocore_platform_micros();
#endif

    // 1. Shared secret K + the two public values, for each negotiated KEX method. The pointers cpub_p / spub_p point at
    //    the values in the hash H. Those are local buffers for DH / curve, and the larger C_INIT / S_REPLY blobs for
    //    the hybrid. The pair k_hash / k_hash_len selects the encoding of K. It is an mpint for DH / curve, and a fixed
    //    32-byte string for the hybrid. The buffer k_be holds K right-aligned. Thus hash_mpint / the KDF strip it to
    //    its minimal form.
    uint8_t k_be[256];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = k_be, .val = 0, .bytes = sizeof(k_be));
    uint8_t cpub[256];
    uint8_t spub[256]; // client / server public value (right-aligned) for DH / curve25519
    const uint8_t *cpub_p = cpub;
    const uint8_t *spub_p = spub;
    size_t cpub_len = 256;
    size_t spub_len = 256;
    const uint8_t *k_hash = k_be;
    size_t k_hash_len = 256;
    embed_bool pub_is_string = EMBED_FALSE;
    embed_bool k_is_string = EMBED_FALSE;
#if SSH_S_REPLY_MAX
    uint8_t s_reply[SSH_S_REPLY_MAX]; // hybrid S_REPLY = ciphertext || Q_S(32)
#endif

    if (s->kex_alg == SSH_KEX_CURVE25519)
    {
        // curve25519-sha256 (RFC 8731): K = X25519(sk, Q_C); Q_C/Q_S hashed as strings.
        uint8_t qc[32];
        uint8_t kk[32];
        if (parse_ecdh_init(payload, len, qc) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        Curve25519V.x25519_args.scalar = s->ecdh_sk;
        Curve25519V.x25519_args.point = qc;
        Curve25519V.x25519_args.out = kk;
        Curve25519.x25519(ssh_pkt[i].crypto_work);
        // Reject a low-order client point (all-zero shared secret) - RFC 7748 §6.1.
        uint8_t zacc = 0;
        for (int b = 0; b < 32; b++)
        {
            zacc |= kk[b];
        }
        if (zacc == 0)
        {
            mmgr_buf_zero(kk, sizeof(kk));
            SshTransportV.i32 = -1;
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = k_be + (256 - 32), .src = kk, .bytes = 32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cpub, .src = qc, .bytes = 32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spub, .src = s->ecdh_pk, .bytes = 32);
        cpub_len = 32;
        spub_len = 32;
        pub_is_string = EMBED_TRUE;
        mmgr_buf_zero(kk, sizeof(kk));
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
        cpub_len = MLKEM768_EK_BYTES + 32;
        spub_p = s_reply; // S_REPLY (ciphertext || Q_S)
        spub_len = MLKEM768_CT_BYTES + 32;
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
        if (!ssh_pkt_slot_storage(&ssh_pkt[i]) ||
            hybrid_sntrup761_x25519(ssh_pkt[i].crypto_work, i, payload, len, s_reply, k_be + (256 - 64)) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        cpub_p = payload + 5; // C_INIT (sntrup761_pk || Q_C), hashed verbatim as a string
        cpub_len = PROTOCORE_SNTRUP761_PK_BYTES + 32;
        spub_p = s_reply; // S_REPLY (ciphertext || Q_S)
        spub_len = PROTOCORE_SNTRUP761_CT_BYTES + 32;
        k_hash = k_be + (256 - 64); // K is exactly 64 bytes (SHA-512), string-encoded
        k_hash_len = 64;
        pub_is_string = EMBED_TRUE;
        k_is_string = EMBED_TRUE;
    }
#endif // PROTOCORE_ENABLE_SSH_SNTRUP761
    else if (s->kex_alg == SSH_KEX_ECDH_NISTP256)
    {
        // ecdh-sha2-nistp256 (RFC 5656 §4): K = X(d_S * Q_C). Q_C/Q_S are 65-byte point strings; K an mpint.
        uint8_t qc[PROTOCORE_ECDSA_P256_PUB_LEN];
        if (parse_ecdh_init_p256(payload, len, qc) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        uint8_t qs[PROTOCORE_ECDSA_P256_PUB_LEN];
        uint8_t kk[PROTOCORE_ECDSA_P256_COORD_LEN];
        // Re-derive our ephemeral public Q_S, then the shared secret. Ecdsa.ecdh validates Q_C is
        // on-curve and the product is not the identity (RFC 5656 §4 point checks).
        const uint8_t *const ecw = ssh_pkt[i].crypto_work;
        embed_bool ecdsa_ok = Ecdsa.pubkey(ecw, s->ecdh_sk, qs);
        embed_bool ec_ok = ecdsa_ok;
        ecdsa_ok = Ecdsa.ecdh(ecw, qc, s->ecdh_sk, kk);
        if (!ec_ok || !ecdsa_ok)
        {
            SshTransportV.i32 = -1;
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = k_be + (256 - PROTOCORE_ECDSA_P256_COORD_LEN), .src = kk,
                   .bytes = PROTOCORE_ECDSA_P256_COORD_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cpub, .src = qc, .bytes = PROTOCORE_ECDSA_P256_PUB_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = spub, .src = qs, .bytes = PROTOCORE_ECDSA_P256_PUB_LEN);
        cpub_len = PROTOCORE_ECDSA_P256_PUB_LEN;
        spub_len = PROTOCORE_ECDSA_P256_PUB_LEN;
        pub_is_string = EMBED_TRUE;
        mmgr_buf_zero(kk, sizeof(kk));
    }
    else
    {
        // diffie-hellman-group14-sha256 (RFC 4253 §8): K = e^y mod p; e/f are mpints.
        uint8_t e_be[256];
        if (ssh_kexdh_parse_init(payload, len, e_be) != 0)
        {
            SshTransportV.i32 = -1;
            return;
        }
        protocore_bignum e;
        BignumV.from_bytes_args.out = &e;
        BignumV.from_bytes_args.bytes = e_be;
        BignumV.from_bytes_args.len = 256;
        Bignum.from_bytes(ssh_pkt[i].crypto_work);
        BignumV.validate_args.v = &e;
        Bignum.dh_validate(ssh_pkt[i].crypto_work);
        if (!BignumV.ok)
        {
            SshTransportV.i32 = -1;
            return;
        }
        protocore_bignum K;
        BignumV.expmod_args.out = &K;
        BignumV.expmod_args.base = &e;
        BignumV.expmod_args.exp = ssh_dh[i].y;
        Bignum.expmod_group14(ssh_pkt[i].crypto_work);
        BignumV.to_bytes_args.bytes = k_be;
        BignumV.to_bytes_args.in = &K;
        Bignum.to_bytes(ssh_pkt[i].crypto_work);
        mmgr_buf_zero(&K, sizeof(K));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cpub, .src = e_be, .bytes = 256);
        BignumV.to_bytes_args.bytes = spub;
        BignumV.to_bytes_args.in = ssh_dh[i].f;
        Bignum.to_bytes(ssh_pkt[i].crypto_work);
    }

    // 2. Host-key blob K_S (per negotiated host-key algorithm).
    uint8_t ks[SSH_RSA_PUBKEY_BLOB_MAX];
    size_t ks_len = 0;
    if (encode_hostkey(i, ks, &ks_len, sizeof(ks)) != 0)
    {
        mmgr_buf_zero(k_be, sizeof(k_be));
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
    SshTransportV.kexhash.is512 = is512;
    protocore_ssh_transport_exchange_hash(work);
    const uint8_t *const H = SshTransportV.kexhash.hash;
    const size_t h_len = SshTransportV.kexhash.hash_len;
    ssh_session_id_latch(i, H, h_len);

    // 4. Sign H with the negotiated host key (rsa-sha2-512/256 or ssh-ed25519).
    uint8_t sig[PROTOCORE_RSA_SIG_BYTES]; // 256 bytes: fits an RSA-2048 sig and a 64-byte ed25519 sig
    size_t sig_len = 0;
    const char *sig_name = NULL;
    if (sign_hash(i, H, h_len, sig, &sig_len, sizeof(sig), &sig_name) != 0)
    {
        mmgr_buf_zero(k_be, sizeof(k_be));
        SshTransportV.i32 = -1;
        return;
    }

    // 5. Assemble the reply, then derive the six session keys (id fixed at first KEX's H).
    if (build_kex_reply(i, ks, ks_len, spub_p, spub_len, sig_name, sig, sig_len, reply_out, reply_len, cap) != 0)
    {
        mmgr_buf_zero(k_be, sizeof(k_be));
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
    mmgr_buf_zero(k_be, sizeof(k_be));

    PhaseMachineV.kex_done_args.i = i;
    PhaseMachine.kex_done(work);
#ifdef PROTOCORE_SSH_KEX_BENCH
    protocore_ssh_kex_bench.last_kexreply_us = (long long)(protocore_platform_micros() - kexreply_t0);
    protocore_ssh_kex_bench.kex_count++;
#endif
    SshTransportV.i32 = 0;
    return;
}

void protocore_ssh_transport_newkeys_sent(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    // This end sent its SSH_MSG_NEWKEYS. The outbound direction now encrypts, with the epoch that this exchange derived
    // (RFC 4253 sec 7.3). The send also closes the sec 7.1 window that this end opened with its KEXINIT.
    ssh_sess[i].out.epoch = 1u - ssh_sess[i].out.epoch;
    ssh_sess[i].out.enc = EMBED_TRUE;
    ssh_sess[i].kexinit_sent = EMBED_FALSE;
#if PROTOCORE_ENABLE_SSH_ZLIB
    // RFC 4253 sec 6.2: the outbound compression context starts again after each key exchange.
    Comp.newkeys_sent(protocore_ssh_comp_span(), i);
#endif
}

void protocore_ssh_transport_newkeys_complete(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshTransportV.slot;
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
    ssh_sess[i].kex_active = EMBED_FALSE;
#if PROTOCORE_ENABLE_SSH_ZLIB
    // Sec 6.2: the inbound context starts again too. The SSH_MSG_NEWKEYS of the peer used the state from before it.
    Comp.newkeys_received(protocore_ssh_comp_span(), i);
#endif
    // Both directions are on the new epoch. Thus the old one goes back. Its keyed GCM contexts go back, and its whole
    // stride in the span of the connection becomes zero (RFC 4253 sec 7.3).
    if (ssh_sess[i].in.epoch == ssh_sess[i].out.epoch)
    {
        SshKeyMat *old = &ssh_keys[i][1u - ssh_sess[i].in.epoch];
        if (old->active && old->cipher_mode_c2s == SSH_CIPHER_AES256GCM)
        {
            AesGcm.key_wipe(old->gcm_ctx_c2s);
        }
        if (old->active && old->cipher_mode_s2c == SSH_CIPHER_AES256GCM)
        {
            AesGcm.key_wipe(old->gcm_ctx_s2c);
        }
        if (old->gcm_ctx_c2s != NULL)
        {
            mmgr_buf_zero(old->gcm_ctx_c2s, SSH_EPOCH_STRIDE); // the epoch opens the run it names
        }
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
    // Reset the re-key timer. The volume/time budget starts from this completed KEX.
    ssh_sess[i].last_kex_ms = Clock.ms;
    SshTransportV.i32 = 0;
    return;
}

void protocore_ssh_transport_rekey_due(const uint8_t *work)
{
    (void)work;
    const uint32_t seq_send = SshTransportV.rekey.seq_send;
    const uint32_t seq_recv = SshTransportV.rekey.seq_recv;
    const uint32_t elapsed_ms = SshTransportV.rekey.elapsed_ms;
    const uint32_t pkt_threshold = SshTransportV.rekey.pkt_threshold;
    const uint32_t time_threshold_ms = SshTransportV.rekey.time_threshold_ms;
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

void protocore_ssh_transport_begin_rekey(const uint8_t *work)
{
    const uint8_t i = SshTransportV.slot;
    uint8_t *out = SshTransportV.out_args.out;
    size_t *out_len = &SshTransportV.out_args.out_len;
    const size_t cap = SshTransportV.out_args.cap;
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
    ssh_sess[i].kex_active = EMBED_TRUE; // an exchange is running from here to NEWKEYS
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
// BSS allocation
// ---------------------------------------------------------------------------

SshPacketState ssh_pkt[MAX_SSH_CONNS];

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// Compute the padding needed so that (5 + payload_len + padding) is a
// multiple of 16 (AES block size). Minimum padding = 4 bytes (RFC 4253 §6).
static size_t compute_padding(size_t payload_len)
{
    size_t total = 5 + payload_len; // 4-byte length + 1-byte padding_len + payload
    size_t remainder = total % 16;
    size_t padding = (remainder == 0) ? 0 : (16 - remainder);
    if (padding < 4)
    {
        padding += 16;
    }
    return padding;
}

// The connection index of @p s, which points into ssh_pkt[]. The memory map of the connection uses it as its key.
static inline uint8_t pkt_slot(const SshPacketState *s)
{
    return (uint8_t)(s - ssh_pkt);
}

embed_bool ssh_pkt_slot_storage(SshPacketState *s)
{
    if (s->tx_wire != NULL)
    {
        return EMBED_TRUE;
    }
    uint8_t *ssh_ptr = Ssh.conn_slot(protocore_ssh_span(), pkt_slot(s));
    uint8_t *base = ssh_ptr;
    if (base == NULL)
    {
        return EMBED_FALSE;
    }
    s->tx_wire = base + SSH_OFF_WIRE;
    s->mac_work = base + SSH_OFF_MAC_WORK;
    s->cipher_work = base + SSH_OFF_CIPHER_WORK;
    s->crypto_work = base + SSH_OFF_CRYPTO_WORK;
    s->rx_buf = base + SSH_OFF_RX_ASM;
    return EMBED_TRUE;
}

// Compute the MAC over 4-byte seq_no || buf with the HMAC that mac_mode names, in the own bytes of the connection. For
// E&M the buf is the plaintext packet; for ETM it is the length field || ciphertext. Writes ssh_mac_len() bytes.
static void compute_mac_mode(uint8_t mac_mode, uint8_t *work, const uint8_t *mac_key, uint32_t seq_no,
                             const uint8_t *buf, size_t buf_len, uint8_t *mac_out)
{
    uint8_t seq_be[4];
    write_u32_be(seq_be, seq_no);
    if (mac_mode == SSH_MAC_HMAC_SHA512 || mac_mode == SSH_MAC_HMAC_SHA512_ETM)
    {
        HmacSha512.init(work, mac_key, 64);
        HmacSha512.update(work, seq_be, 4);
        HmacSha512.update(work, buf, buf_len);
        HmacSha512.final(work, mac_out);
    }
    else
    {
        HmacSha256.init(work, mac_key, 32);
        HmacSha256.update(work, seq_be, 4);
        HmacSha256.update(work, buf, buf_len);
        HmacSha256.final(work, mac_out);
    }
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

void ssh_pkt_init(uint8_t i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    SshPacketState *s = &ssh_pkt[i];
    // The wire buffer is a persistent borrow, bound to the connection index, and not to the connection itself. It never
    // goes back. Thus it carries across to the next connection at this index.
    uint8_t *wire = s->tx_wire;
    uint8_t *macw = s->mac_work;
    uint8_t *ciphw = s->cipher_work;
    uint8_t *kexw = s->crypto_work;
    uint8_t *rx = s->rx_buf;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = s, .val = 0,
               .bytes = sizeof(*s)); // is_client defaults false = server role
    s->tx_wire = wire;
    s->mac_work = macw;
    s->cipher_work = ciphw;
    s->crypto_work = kexw;
    s->rx_buf = rx;
}

void ssh_pkt_set_client(uint8_t i)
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
static embed_bool kex_window_admits(uint8_t msg)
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

// True when connection @p i can put a message of this number on the wire now. The window opens when this end sends its
// KEXINIT, and not when an exchange starts. At the start of an exchange, this end did not send its own KEXINIT yet.
static embed_bool ssh_may_send(uint8_t i, uint8_t msg)
{
    return i < MAX_SSH_CONNS && (!ssh_sess[i].kexinit_sent || kex_window_admits(msg));
}

int ssh_pkt_emit(uint8_t i, const uint8_t *payload, size_t len, const SshDir *dir)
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
    if (!ssh_pkt_slot_storage(s))
    {
        return -1;
    }

    // A packet is already in its frame, and the drain did not send it yet. Append this one after it. The wire of the
    // connection holds two (SSH_WIRE_CAP). Thus a server pair with frames back-to-back leaves on the same drain, and
    // the second does not drop. The fill point is tx_len; ssh_pkt_send frames from there and bumps the send sequence.
    // Thus the two packets carry consecutive seq numbers.
    size_t off = 0;
    if (s->tx_ready)
    {
        off = s->tx_len;
    }
    size_t wlen = 0;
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

static inline const uint8_t *km_send_chacha(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->chacha_key_c2s : km->chacha_key_s2c;
}
static inline const uint8_t *km_recv_chacha(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->chacha_key_s2c : km->chacha_key_c2s;
}
static inline const uint8_t *km_send_aes_key(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_key_c2s : km->aes_key_s2c;
}
static inline uint8_t *km_send_aes_iv(SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_iv_c2s : km->aes_iv_s2c;
}
static inline const uint8_t *km_recv_aes_key(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_key_s2c : km->aes_key_c2s;
}
// GCM keeps a keyed context for each direction, and not a raw key. The install step (ssh_dh.c) builds the schedule one
// time, and each packet uses it again. A new schedule costs ~9,200 cycles for each packet size. Without the kept
// context, that cost is the largest part of small interactive traffic.
static inline uint8_t *km_send_gcm(SshKeyMat *km, embed_bool cli)
{
    return cli ? km->gcm_ctx_c2s : km->gcm_ctx_s2c;
}
static inline uint8_t *km_recv_gcm(SshKeyMat *km, embed_bool cli)
{
    return cli ? km->gcm_ctx_s2c : km->gcm_ctx_c2s;
}
static inline uint8_t *km_recv_aes_iv(SshKeyMat *km, embed_bool cli)
{
    return cli ? km->aes_iv_s2c : km->aes_iv_c2s;
}
static inline const uint8_t *km_send_mac(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->mac_key_c2s : km->mac_key_s2c;
}
static inline const uint8_t *km_recv_mac(const SshKeyMat *km, embed_bool cli)
{
    return cli ? km->mac_key_s2c : km->mac_key_c2s;
}
// The negotiation selects the cipher and the MAC for each direction (RFC 4253 sec 7.1). Thus the mode travels with the
// key set: what we send under, and what we expect to receive under.
static inline uint8_t km_send_cipher(const SshKeyMat *km, embed_bool cli)
{
    if (cli)
    {
        return km->cipher_mode_c2s;
    }
    return km->cipher_mode_s2c;
}
static inline uint8_t km_recv_cipher(const SshKeyMat *km, embed_bool cli)
{
    if (cli)
    {
        return km->cipher_mode_s2c;
    }
    return km->cipher_mode_c2s;
}
static inline uint8_t km_send_mac_mode(const SshKeyMat *km, embed_bool cli)
{
    if (cli)
    {
        return km->mac_mode_c2s;
    }
    return km->mac_mode_s2c;
}
static inline uint8_t km_recv_mac_mode(const SshKeyMat *km, embed_bool cli)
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

int ssh_pkt_send_at(uint8_t i, uint8_t *out, size_t payload_len, size_t *out_len, size_t out_cap, const SshDir *dir)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    // The build of the payload is in place at SSH_WIRE_PAYLOAD_OFF. Thus its message number is there.
    const uint8_t msg_no = (payload_len >= 1) ? out[SSH_WIRE_PAYLOAD_OFF] : 0u;
    if (payload_len < 1 || !ssh_may_send(i, msg_no))
    {
        return -1;
    }
    // Framing our KEXINIT is what opens the sec 7.1 window; ssh_newkeys_sent() closes it.
    if (msg_no == SSH_MSG_KEXINIT)
    {
        ssh_sess[i].kexinit_sent = EMBED_TRUE;
    }
    SshPacketState *s = &ssh_pkt[i];
    SshKeyMat *km = &ssh_keys[i][dir->epoch];

    // Sequence overflow guard.
    if (s->seq_no_send >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        return -1;
    }

    if (!ssh_pkt_slot_storage(s))
    {
        return -1;
    }

#if PROTOCORE_ENABLE_SSH_ZLIB
    // Compression (RFC 4253 §6.2) changes the payload BEFORE the padding and the encryption, when the s2c stream is
    // active. The compressor keeps state (context takeover). Thus a full send must come after this call, with the same
    // atomicity as the stateful cipher below. The wire buffer has the size SSH_WIRE_CAP. Thus the compressed payload
    // can never overflow out_cap and lose sync.
    embed_bool comp_ok = Comp.s2c_active(protocore_ssh_comp_span(), i);
    if (comp_ok)
    {
        // TODO(connection span): the output of the compressor still borrows, and it has no named offset yet.
        size_t bound = ssh_deflate_bound(payload_len);
        uint8_t *cbuf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(bound, protocore_plain_owner());
        size_t clen = 0;
        // Staged inside the guard: as the right operand of `||` this must not run when the
        // allocation above it failed.
        embed_bool comp_failed = (cbuf == NULL);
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
    const uint8_t send_cipher = km_send_cipher(km, cli);
    const uint8_t send_mac_mode = km_send_mac_mode(km, cli);
    embed_bool chacha = dir->enc && send_cipher == SSH_CIPHER_CHACHA20POLY1305;
    embed_bool gcm = dir->enc && send_cipher == SSH_CIPHER_AES256GCM;
    embed_bool etm = dir->enc && send_cipher == SSH_CIPHER_AES256CTR && ssh_mac_is_etm(send_mac_mode);
    size_t pad_len;
    size_t tag_len;
    if (chacha)
    {
        size_t base = 1 + payload_len;
        pad_len = 8 - (base % 8);
        if (pad_len < 4)
        {
            pad_len += 8;
        }
        tag_len = PROTOCORE_CHACHAPOLY_TAG_LEN;
    }
    else if (gcm)
    {
        size_t base = 1 + payload_len;
        pad_len = 16 - (base % 16);
        if (pad_len < 4)
        {
            pad_len += 16;
        }
        tag_len = PROTOCORE_AESGCM_TAG_LEN;
    }
    else if (etm)
    {
        size_t base = 1 + payload_len;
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
    size_t pkt_len = 1 + payload_len + pad_len; // padding_length + payload + padding
    size_t wire_len = 4 + pkt_len + tag_len;

    if (wire_len > out_cap)
    {
        return -1;
    }

    // Frame around the payload that is already at out + SSH_WIRE_PAYLOAD_OFF.
    write_u32_be(out, (uint32_t)pkt_len); // packet_length
    out[4] = (uint8_t)pad_len;            // padding_length
    RngV.fill_args.out = out + 5 + payload_len;
    RngV.fill_args.len = pad_len;
    Rng.fill(protocore_rng_span()); // random padding

    if (chacha)
    {
        // Encrypt length (header key) + payload (main key) and append the Poly1305 tag.
        ChachaPolyV.encrypt_args.key = km_send_chacha(km, cli);
        ChachaPolyV.encrypt_args.src = out;
        ChachaPolyV.encrypt_args.dest = out;
        ChachaPolyV.encrypt_args.seqnr = s->seq_no_send;
        ChachaPolyV.encrypt_args.payload_len = (uint32_t)pkt_len;
        ChachaPoly.encrypt(s->cipher_work);
    }
    else if (gcm)
    {
        // aes256-gcm@openssh.com: length stays in clear (it is the AAD); seal the packet body in
        // place and append the 16-byte GCM tag. The context's invocation counter advances by one.
        // Seal in place (tag appended after the ciphertext), then advance the RFC 5647 invocation counter.
        uint8_t *iv = km_send_aes_iv(km, cli);
        AesGcmV.seal_args.nonce = iv;
        AesGcmV.seal_args.aad = out;
        AesGcmV.seal_args.aad_len = 4;
        AesGcmV.seal_args.pt = out + 4;
        AesGcmV.seal_args.pt_len = pkt_len;
        AesGcmV.seal_args.ct_out = out + 4;
        AesGcmV.seal_args.tag_out = out + 4 + pkt_len;
        AesGcm.seal(km_send_gcm(km, cli));
        AesGcmV.iv_args.iv = iv;
        AesGcm.iv_increment(km_send_gcm(km, cli));
    }
    else if (etm)
    {
        // Encrypt-then-MAC: length stays in clear; encrypt the payload, then MAC over (length||ct).
        Aes256CtrV.crypt_args.key = km_send_aes_key(km, cli);
        Aes256CtrV.crypt_args.counter = km_send_aes_iv(km, cli);
        Aes256CtrV.crypt_args.in = out + 4;
        Aes256CtrV.crypt_args.out = out + 4;
        Aes256CtrV.crypt_args.len = pkt_len;
        Aes256Ctr.crypt(s->cipher_work);
        compute_mac_mode(send_mac_mode, s->mac_work, km_send_mac(km, cli), s->seq_no_send, out, 4 + pkt_len,
                         out + 4 + pkt_len);
    }
    else if (dir->enc)
    {
        // Encrypt-and-MAC: MAC over plaintext (seq || unencrypted packet), then AES-256-CTR.
        uint8_t mac[64];
        compute_mac_mode(send_mac_mode, s->mac_work, km_send_mac(km, cli), s->seq_no_send, out, 4 + pkt_len, mac);
        Aes256CtrV.crypt_args.key = km_send_aes_key(km, cli);
        Aes256CtrV.crypt_args.counter = km_send_aes_iv(km, cli);
        Aes256CtrV.crypt_args.in = out;
        Aes256CtrV.crypt_args.out = out;
        Aes256CtrV.crypt_args.len = 4 + pkt_len;
        Aes256Ctr.crypt(s->cipher_work);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 4 + pkt_len, .src = mac, .bytes = tag_len);
        mmgr_buf_zero(mac, sizeof(mac));
    }

    *out_len = wire_len;
    s->seq_no_send++;
    return 0;
}

int ssh_pkt_send(uint8_t i, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t *out_len, size_t out_cap,
                 const SshDir *dir)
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
static int ssh_dispatch_payload(uint8_t i, const uint8_t *payload, size_t payload_len, ssh_msg_handler_t handler)
{
    // RFC 4253 sec 6: a payload starts with its message number. With no payload, the next octet is padding.
    if (payload_len < 1)
    {
        return -1;
    }
#if PROTOCORE_ENABLE_SSH_ZLIB
    embed_bool comp_ok = Comp.c2s_active(protocore_ssh_comp_span(), i);
    if (comp_ok)
    {
        uint8_t *dbuf =
            (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner());
        size_t dlen = 0;
        // Staged inside the guard: as the right operand of `||` this must not run when the
        // allocation above it failed.
        embed_bool inflate_failed = (dbuf == NULL);
        if (!inflate_failed)
        {
            int comp_n = Comp.c2s(protocore_ssh_comp_span(), i, payload, payload_len, dbuf, SSH_PKT_BUF_SIZE, &dlen);
            inflate_failed = (comp_n != 0);
        }
        if (inflate_failed)
        {
            protocore_plain_guard()->buf_release(dbuf, protocore_plain_owner());
            return -1; // malformed stream, or a payload that decompresses beyond the uncompressed limit
        }
        if (dlen == 0)
        {
            protocore_plain_guard()->buf_release(dbuf, protocore_plain_owner());
            return 0; // the packet carried only flush bits (no message); consume it and move on
        }
        handler(i, dbuf[0], dbuf, dlen);
        protocore_plain_guard()->buf_release(dbuf, protocore_plain_owner());
        return 0;
    }
#endif
    handler(i, payload[0], payload, payload_len);
    return 0;
}

// Extract one packet from the head of the RX buffer, and dispatch it to @p handler. Every cipher path returns the same
// tri-state. Thus the extract loop of ssh_pkt_recv can stay flat. 1 = one packet used (continue). 0 = not complete
// (need more bytes, stop). -1 = fatal: the paths that need it already wiped the buffer, and the caller must disconnect.
// One function for each cipher mode keeps each within the budget of depth and cognitive complexity.

static int ssh_recv_chachapoly(uint8_t i, SshPacketState *s, const SshKeyMat *km, ssh_msg_handler_t handler)
{
    // chacha20-poly1305@openssh.com. The sequence number is the key. Thus the decrypt of the length has no state, and
    // can repeat. It needs no cipher-state peek/restore.
    const uint8_t *rk = km_recv_chacha(km, s->is_client); // recv: client s2c, server c2s
    ChachaPolyV.length_args.key = rk;
    ChachaPolyV.length_args.enc_len = s->rx_buf;
    ChachaPolyV.length_args.seqnr = s->seq_no_recv;
    ChachaPoly.get_length(s->cipher_work);
    uint32_t pkt_len = ChachaPolyV.length;
    // The whole packet must fit the reassembly region that rx_buf spans (RFC 4253 sec 6.1: 35000 bytes with the tag).
    if (pkt_len < 1 || pkt_len > SSH_RX_ASM_CAP - 4 - PROTOCORE_CHACHAPOLY_TAG_LEN)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    size_t wire_need = 4 + pkt_len + PROTOCORE_CHACHAPOLY_TAG_LEN;
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet
    }

    // Verify the Poly1305 tag over the ciphertext, then decrypt in place. The check of the tag comes before the write
    // of a single byte. Thus a failure leaves the ciphertext as it is, and no plaintext.
    ChachaPolyV.decrypt_args.key = rk;
    ChachaPolyV.decrypt_args.src = s->rx_buf;
    ChachaPolyV.decrypt_args.dest = s->rx_buf;
    ChachaPolyV.decrypt_args.seqnr = s->seq_no_recv;
    ChachaPolyV.decrypt_args.payload_len = pkt_len;
    ChachaPoly.decrypt(s->cipher_work);
    if (!ChachaPolyV.ok)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1; // caller must close connection
    }

    if (s->seq_no_recv >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    s->seq_no_recv++;

    uint8_t pad_len_byte = s->rx_buf[4];
    if (pad_len_byte < 4 || pad_len_byte >= pkt_len)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    size_t payload_len = pkt_len - 1 - pad_len_byte;
    if (ssh_dispatch_payload(i, s->rx_buf + 5, payload_len, handler) < 0)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }

    // Consume, then wipe the plaintext the shift left behind.
    size_t consumed = wire_need;
    size_t left = s->rx_len - consumed;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + consumed, .bytes = left);
    mmgr_buf_zero(s->rx_buf + left, consumed);
    s->rx_len = left;
    return 1;
}

static int ssh_recv_aesgcm(uint8_t i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    // aes256-gcm@openssh.com (RFC 5647). The 4-byte packet_length goes in the clear, and is the additional
    // authenticated data of the AEAD. The step verifies the 16-byte GCM tag over (length || ciphertext) BEFORE it makes
    // any plaintext.
    uint32_t pkt_len = read_u32_be(s->rx_buf);
    // The encrypted part (pkt_len) must be a positive whole number of AES blocks. The whole packet must fit the
    // reassembly region (RFC 4253 sec 6.1: 35000 bytes with the tag).
    if (pkt_len < 1 || pkt_len > SSH_RX_ASM_CAP - 4 - PROTOCORE_AESGCM_TAG_LEN || (pkt_len % 16) != 0)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    size_t wire_need = 4 + pkt_len + PROTOCORE_AESGCM_TAG_LEN;
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet
    }

    const size_t scratch_sz = pkt_len; // plaintext = padding_length || payload || padding
    uint8_t *scratch = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(scratch_sz, protocore_plain_owner());
    if (!scratch)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }

    // Verify the GCM tag over (length || ciphertext), then decrypt. No plaintext on failure.
    uint8_t *iv = km_recv_aes_iv(km, s->is_client);
    AesGcmV.open_args.nonce = iv;
    AesGcmV.open_args.aad = s->rx_buf;
    AesGcmV.open_args.aad_len = 4;
    AesGcmV.open_args.ct = s->rx_buf + 4;
    AesGcmV.open_args.ct_len = pkt_len;
    AesGcmV.open_args.tag = s->rx_buf + 4 + pkt_len;
    AesGcmV.open_args.out = scratch;
    AesGcm.open(km_recv_gcm(km, s->is_client));
    if (!AesGcmV.ok)
    {
        mmgr_buf_zero(scratch, scratch_sz);
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        protocore_plain_guard()->buf_release(scratch, protocore_plain_owner());
        return -1; // caller must close connection
    }
    // Tag verified: advance the RFC 5647 invocation counter (recv success).
    AesGcmV.iv_args.iv = iv;
    AesGcm.iv_increment(km_recv_gcm(km, s->is_client));

    if (s->seq_no_recv >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        mmgr_buf_zero(scratch, scratch_sz);
        protocore_plain_guard()->buf_release(scratch, protocore_plain_owner());
        return -1;
    }
    s->seq_no_recv++;

    uint8_t pad_len_byte = scratch[0];
    if (pad_len_byte < 4 || pad_len_byte >= pkt_len)
    {
        mmgr_buf_zero(scratch, scratch_sz);
        protocore_plain_guard()->buf_release(scratch, protocore_plain_owner());
        return -1;
    }
    size_t payload_len = pkt_len - 1 - pad_len_byte;
    if (ssh_dispatch_payload(i, scratch + 1, payload_len, handler) < 0)
    {
        mmgr_buf_zero(scratch, scratch_sz);
        protocore_plain_guard()->buf_release(scratch, protocore_plain_owner());
        return -1;
    }

    size_t consumed = wire_need;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + consumed,
               .bytes = s->rx_len - consumed);
    s->rx_len -= consumed;
    mmgr_buf_zero(scratch, scratch_sz);
    protocore_plain_guard()->buf_release(scratch, protocore_plain_owner());
    return 1;
}

static int ssh_recv_ctr_etm(uint8_t i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    // aes256-ctr + encrypt-then-MAC. The 4-byte packet_length goes in the clear. The step verifies the MAC over
    // (length || ciphertext) BEFORE it decrypts anything.
    uint32_t pkt_len = read_u32_be(s->rx_buf);
    const uint8_t recv_mac_mode = km_recv_mac_mode(km, s->is_client);
    size_t mac_tag = ssh_mac_len(recv_mac_mode);
    // The encrypted part (pkt_len) must be a positive whole number of AES blocks. The whole packet must fit the
    // reassembly region (RFC 4253 sec 6.1: 35000 bytes with the mac).
    if (pkt_len < 1 || pkt_len > SSH_RX_ASM_CAP - 4 - mac_tag || (pkt_len % 16) != 0)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    size_t wire_need = 4 + pkt_len + mac_tag;
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet
    }

    uint8_t expected_mac[64];
    compute_mac_mode(recv_mac_mode, s->mac_work, km_recv_mac(km, s->is_client), s->seq_no_recv, s->rx_buf, 4 + pkt_len,
                     expected_mac);
    if (!protocore_ct_eq(expected_mac, s->rx_buf + 4 + pkt_len, mac_tag))
    {
        mmgr_buf_zero(expected_mac, sizeof(expected_mac));
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1; // caller must close connection
    }
    mmgr_buf_zero(expected_mac, sizeof(expected_mac));

    if (s->seq_no_recv >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        return -1;
    }
    s->seq_no_recv++;

    // MAC verified -> decrypt in place (advances c2s_ctx by exactly pkt_len/16 blocks). The MAC covered length ||
    // ciphertext. Thus nothing needs the ciphertext now, and the step unwraps the packet in its place.
    Aes256CtrV.crypt_args.key = km_recv_aes_key(km, s->is_client);
    Aes256CtrV.crypt_args.counter = km_recv_aes_iv(km, s->is_client);
    Aes256CtrV.crypt_args.in = s->rx_buf + 4;
    Aes256CtrV.crypt_args.out = s->rx_buf + 4;
    Aes256CtrV.crypt_args.len = pkt_len;
    Aes256Ctr.crypt(s->cipher_work);

    // rx_buf + 4 = padding_length || payload || padding.
    uint8_t pad_len_byte = s->rx_buf[4];
    if (pad_len_byte < 4 || pad_len_byte >= pkt_len)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    size_t payload_len = pkt_len - 1 - pad_len_byte;
    if (ssh_dispatch_payload(i, s->rx_buf + 5, payload_len, handler) < 0)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }

    size_t consumed = wire_need;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + consumed,
               .bytes = s->rx_len - consumed);
    // Wipe what the shift left behind. The step decrypted this packet in place. Thus the tail past the new length still
    // holds its plaintext.
    mmgr_buf_zero(s->rx_buf + (s->rx_len - consumed), consumed);
    s->rx_len -= consumed;
    return 1;
}

static int ssh_recv_ctr_emac(uint8_t i, SshPacketState *s, SshKeyMat *km, ssh_msg_handler_t handler)
{
    // aes256-ctr + encrypt-and-MAC. We need the first cipher block (16 bytes) for the length.
    if (s->rx_len < 16)
    {
        return 0; // wait for more data
    }

    // --- Peek packet_length, and do NOT move the cipher forward --- Decrypt only the 4-byte length prefix against the
    // current counter block. The counter stays the same, and no cipher state touches the stack. All work memory stays
    // in the shared crypto scratch.
    const uint8_t *rk = km_recv_aes_key(km, s->is_client); // recv: client s2c, server c2s
    uint8_t *rctr = km_recv_aes_iv(km, s->is_client);
    Aes256CtrV.get_length_args.key = rk;
    Aes256CtrV.get_length_args.counter = rctr;
    Aes256CtrV.get_length_args.enc4 = s->rx_buf;
    Aes256Ctr.get_length(s->cipher_work);
    uint32_t pkt_len = Aes256CtrV.length;

    // Validate length. The encrypted portion (4 + pkt_len) must be a
    // whole number of AES blocks (RFC 4253 §6 padding guarantees this).
    // Explicit cast widens the length before the sum
    const size_t enc_len = 4u + (size_t)pkt_len;
    const uint8_t recv_mac_mode = km_recv_mac_mode(km, s->is_client);
    size_t mac_tag = ssh_mac_len(recv_mac_mode);
    // The whole packet must fit the reassembly region (RFC 4253 sec 6.1: 35000 bytes with the mac). The encrypted part
    // must be a whole number of AES blocks. The bound is on pkt_len, because 4 + pkt_len can wrap where size_t has 32
    // bits.
    if (pkt_len < 1 || pkt_len > SSH_RX_ASM_CAP - 4 - mac_tag || (enc_len % 16) != 0)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }

    size_t wire_need = enc_len + mac_tag;
    if (s->rx_len < wire_need)
    {
        return 0; // incomplete packet; cipher state already restored
    }

    // Full packet present. Decrypt EXACTLY the encrypted portion in place, which advances the recv counter by exactly
    // enc_len/16 blocks and leaves it aligned on the next packet boundary. The mac goes in the clear, past enc_len.
    // Thus the decrypt here does not change it.
    const uint8_t *rx_mac = s->rx_buf + enc_len;
    Aes256CtrV.crypt_args.key = rk;
    Aes256CtrV.crypt_args.counter = rctr;
    Aes256CtrV.crypt_args.in = s->rx_buf;
    Aes256CtrV.crypt_args.out = s->rx_buf;
    Aes256CtrV.crypt_args.len = enc_len;
    Aes256Ctr.crypt(s->cipher_work);

    // Verify MAC over seq_no || plaintext(rx_buf[0..enc_len)).
    uint8_t expected_mac[64];
    compute_mac_mode(recv_mac_mode, s->mac_work, km_recv_mac(km, s->is_client), s->seq_no_recv, s->rx_buf, enc_len,
                     expected_mac);

    if (!protocore_ct_eq(expected_mac, rx_mac, mac_tag))
    {
        // MAC failure: zero everything and disconnect.
        mmgr_buf_zero(expected_mac, sizeof(expected_mac));
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1; // caller must close connection
    }
    mmgr_buf_zero(expected_mac, sizeof(expected_mac));

    // MAC verified. Sequence overflow guard.
    if (s->seq_no_recv >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    s->seq_no_recv++;

    // Extract payload: rx_buf[5 .. 5 + payload_len - 1]
    uint8_t pad_len_byte = s->rx_buf[4];
    // RFC 4253 6: there MUST be at least 4 bytes of padding, and it cannot
    // exceed the packet (which would underflow payload_len).
    if (pad_len_byte < 4 || pad_len_byte >= pkt_len)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    size_t payload_len = pkt_len - 1 - pad_len_byte;
    if (ssh_dispatch_payload(i, s->rx_buf + 5, payload_len, handler) < 0)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }

    // Consume from rx_buf, then wipe the plaintext the shift left behind.
    size_t consumed = wire_need;
    size_t left = s->rx_len - consumed;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + consumed, .bytes = left);
    mmgr_buf_zero(s->rx_buf + left, consumed);
    s->rx_len = left;
    return 1;
}

static int ssh_recv_plain(uint8_t i, SshPacketState *s, const SshKeyMat *km, ssh_msg_handler_t handler)
{
    (void)km; // no keys before NEWKEYS
    // Unencrypted path (during initial handshake / before NEWKEYS).
    uint32_t pkt_len = read_u32_be(s->rx_buf);
    // The whole packet must fit the reassembly region (RFC 4253 sec 6.1: 35000 bytes).
    if (pkt_len < 1 || pkt_len > SSH_RX_ASM_CAP - 4)
    {
        mmgr_buf_zero(s->rx_buf, s->rx_len);
        s->rx_len = 0;
        return -1;
    }
    size_t wire_need = 4 + pkt_len; // no MAC before NEWKEYS
    if (s->rx_len < wire_need)
    {
        return 0;
    }

    if (s->seq_no_recv >= SSH_SEQ_CLOSE_THRESHOLD)
    {
        return -1;
    }
    s->seq_no_recv++;

    uint8_t pad_len_byte = s->rx_buf[4];
    // RFC 4253 sec 6: at least four bytes of padding, the same bound the four encrypted paths hold.
    if (pad_len_byte < 4 || pad_len_byte >= pkt_len)
    {
        return -1;
    }
    size_t payload_len = pkt_len - 1 - pad_len_byte;
    if (ssh_dispatch_payload(i, s->rx_buf + 5, payload_len, handler) < 0)
    {
        return -1;
    }

    size_t consumed = wire_need;
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->rx_buf, .src = s->rx_buf + consumed,
               .bytes = s->rx_len - consumed);
    s->rx_len -= consumed;
    return 1;
}

int ssh_pkt_recv(uint8_t i, const uint8_t *data, size_t len, ssh_msg_handler_t handler, const SshDir *dir)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    SshPacketState *s = &ssh_pkt[i];

    if (!ssh_pkt_slot_storage(s))
    {
        return -1;
    }

    // Use the input in steps. Append as much as fits the (single-packet) receive buffer, extract every complete
    // packet to drain it, then append more. Thus one TCP read with several pipelined packets goes through. The
    // step does not reject it when the read is larger than the region. An example is a large SFTP write in
    // back-to-back CHANNEL_DATA messages.
    while (len > 0)
    {
        size_t space = SSH_RX_ASM_CAP - s->rx_len;
        if (space == 0)
        {
            // The buffer is full, and the step cannot extract a complete packet. Thus a single packet is larger than
            // the buffer. Discard and disconnect.
            mmgr_buf_zero(s->rx_buf, s->rx_len);
            s->rx_len = 0;
            return -1;
        }
        size_t take = len < space ? len : space;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->rx_buf + s->rx_len, .src = data, .bytes = take);
        s->rx_len += take;
        data += take;
        len -= take;

        // Extract complete packets.
        while (s->rx_len >= 4)
        {
            int r = 0;
            // A NEWKEYS in this read moves the epoch of the direction (RFC 4253 sec 7.3), and the packet after it
            // takes the new keys. Thus each packet reads the keys of the epoch it arrives in.
            SshKeyMat *km = &ssh_keys[i][dir->epoch];
            const uint8_t recv_cipher = km_recv_cipher(km, s->is_client);
            if (dir->enc && recv_cipher == SSH_CIPHER_CHACHA20POLY1305)
            {
                r = ssh_recv_chachapoly(i, s, km, handler);
            }
            else if (dir->enc && recv_cipher == SSH_CIPHER_AES256GCM)
            {
                r = ssh_recv_aesgcm(i, s, km, handler);
            }
            else if (dir->enc && ssh_mac_is_etm(km_recv_mac_mode(km, s->is_client)))
            {
                r = ssh_recv_ctr_etm(i, s, km, handler);
            }
            else if (dir->enc)
            {
                r = ssh_recv_ctr_emac(i, s, km, handler);
            }
            else
            {
                r = ssh_recv_plain(i, s, km, handler);
            }

            if (r < 0)
            {
                return -1;
            }
            if (r == 0)
            {
                break; // incomplete packet - append more input and retry
            }
        } // extract-complete-packets loop
    } // incremental-append loop

    return 0;
}

// ---------------------------------------------------------------------------
// Disconnect
// ---------------------------------------------------------------------------

int ssh_pkt_disconnect(uint8_t i, uint32_t reason_code, uint8_t *out, size_t *out_len, size_t out_cap,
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
    if (out != NULL && out_cap > SSH_WIRE_PAYLOAD_OFF)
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
void ssh_session_id_latch(uint8_t i, const uint8_t *h, size_t h_len)
{
    if (i >= MAX_SSH_CONNS || h == NULL || h_len == 0 || h_len > SSH_KEXHASH_MAX_LEN)
    {
        return;
    }
    SshSession *s = &ssh_sess[i];
    if (s->have_session_id || s->session_id == NULL)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->session_id, .src = h, .bytes = h_len);
    s->session_id_len = (uint8_t)h_len;
    s->have_session_id = EMBED_TRUE;
}

const uint8_t *ssh_session_id(uint8_t i, size_t *len)
{
    if (i >= MAX_SSH_CONNS || len == NULL || !ssh_sess[i].have_session_id)
    {
        return NULL;
    }
    *len = ssh_sess[i].session_id_len;
    return ssh_sess[i].session_id;
}

// ---------------------------------------------------------------------------
// RFC 4253 sec 11.4 - Reserved Messages
// ---------------------------------------------------------------------------

// byte SSH_MSG_UNIMPLEMENTED, uint32 packet sequence number of rejected message. ssh_pkt_recv has
// already counted the rejected packet. Thus its number is one below the next one expected.
int ssh_pkt_unimplemented(uint8_t i, uint8_t *out, size_t *out_len, size_t out_cap)
{
    if (i >= MAX_SSH_CONNS || out == NULL || out_len == NULL || out_cap < SSH_UNIMPLEMENTED_LEN)
    {
        return -1;
    }
    const uint32_t rejected = ssh_pkt[i].seq_no_recv - 1u;
    out[0] = SSH_MSG_UNIMPLEMENTED;
    out[1] = (uint8_t)(rejected >> 24);
    out[2] = (uint8_t)(rejected >> 16);
    out[3] = (uint8_t)(rejected >> 8);
    out[4] = (uint8_t)(rejected);
    *out_len = SSH_UNIMPLEMENTED_LEN;
    return 0;
}

// ---------------------------------------------------------------------------
// RFC 4253 sec 8 - diffie-hellman-group14 engine, sec 7.2 key derivation
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// DH key generation
// ---------------------------------------------------------------------------

int ssh_dh_generate(uint8_t i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return -1;
    }
    SshDhState *dh = &ssh_dh[i];

    // Generate a random 2048-bit private scalar y. RFC 4253 §8 specifies no minimum bit-length for y. It only requires
    // y in [1, p-1]. Common practice is a full 2048-bit random value, which ensures the discrete-log is as hard as the
    // group order.
    RngV.fill_args.out = (uint8_t *)dh->y->d;
    RngV.fill_args.len = sizeof(protocore_bignum);
    Rng.fill(protocore_rng_span());

    // Make sure that y < p: clear the two MSBs. This is conservative, because a rejection sample also works. A single
    // mask is sufficient, because p ≈ 2^2048, and a clear of 2 bits keeps y in range.
    dh->y->d[PROTOCORE_BN_LIMBS - 1] &= 0x3FFFFFFFu;
    // Also ensure y > 1 (set bit 1 of the LSB limb to avoid pathological y=0,1).
    dh->y->d[0] |= 0x00000002u;

    // f = g^y mod p  (g = 2 for group-14)
    BignumV.expmod_args.out = dh->f;
    BignumV.expmod_args.base = &group14_g;
    BignumV.expmod_args.exp = dh->y;
    Bignum.expmod_group14(ssh_pkt[i].crypto_work);

    return 0;
}

// ---------------------------------------------------------------------------
// Session key derivation (RFC 4253 §7.2)
// ---------------------------------------------------------------------------

// Hash the shared secret K as an SSH mpint into @p ctx (RFC 4251 §5 / RFC 4253 §7.2). The form is big-endian, with a
// 4-byte length prefix. A leading 0x00 is there only if the MSB is 1. The canonical form strips all UNNECESSARY leading
// 0x00 bytes. The exchange hash encodes K the same way (hash_mpint). Thus the KDF must too: if K has any high-order
// zero bytes (~1/256 of handshakes) a spec-compliant peer strips them and would otherwise derive different keys.
static void hash_mpint_K(uint8_t *work, const uint8_t K_be[256])
{
    size_t off = 0;
    while (off < 256 && K_be[off] == 0x00u)
    {
        off++;
    }
    if (off == 256) // K == 0: empty mpint (not reachable for a real DH secret)
    {
        uint8_t len_be[4] = {0, 0, 0, 0};
        hash_bytes(work, len_be, 4);
        return;
    }
    embed_bool pad = (K_be[off] & 0x80u) != 0;
    uint32_t mlen = (uint32_t)(256 - off);
    if (pad)
    {
        mlen++;
    }
    uint8_t len_be[4] = {(uint8_t)(mlen >> 24), (uint8_t)(mlen >> 16), (uint8_t)(mlen >> 8), (uint8_t)mlen};
    hash_bytes(work, len_be, 4);
    if (pad)
    {
        uint8_t zero = 0x00u;
        hash_bytes(work, &zero, 1);
    }
    hash_bytes(work, K_be + off, 256 - off);
}

// Hybrid KEX: K is a fixed HASH output (32 for mlkem-sha256, 64 for sntrup761-sha512). The hash takes it as a plain SSH
// string (RFC 4251 §5): the length prefix, then the bytes as they are, with NO mpint sign/strip. It is in the last @p
// klen octets of the right-aligned K_be buffer. H and this KDF encode K the same.
static void hash_string_K(uint8_t *work, const uint8_t K_be[256], size_t klen)
{
    uint8_t len_be[4] = {(uint8_t)(klen >> 24), (uint8_t)(klen >> 16), (uint8_t)(klen >> 8), (uint8_t)klen};
    hash_bytes(work, len_be, 4);
    hash_bytes(work, K_be + (256 - klen), klen);
}

static inline void hash_K(uint8_t *work, const uint8_t K_be[256], embed_bool k_is_string, size_t k_str_len)
{
    if (k_is_string)
    {
        hash_string_K(work, K_be, k_str_len);
    }
    else
    {
        hash_mpint_K(work, K_be);
    }
}

// The region of the caller, split by offset, as the own borrow of the connection is. The exchange hash works out of the
// front, and the K1 || K2 chain grows behind it. A caller hands in PROTOCORE_SSH_KDF_BORROW bytes.
#define SSH_KDF_OFF_HASH 0u
#define SSH_KDF_OFF_ACC (SSH_KDF_OFF_HASH + PROTOCORE_SSH_KEXHASH_BORROW)
static_assert(SSH_KDF_OFF_ACC + SSH_KDF_MAX <= PROTOCORE_SSH_KDF_BORROW,
              "PROTOCORE_SSH_KDF_BORROW is short of the exchange-hash region and the K1 || K2 chain - "
              "raise it in protocore_config.h, which sums it into the secure arena");

// RFC 4253 §7.2 key derivation, for any length, over the hash of the KEX method. That is SHA-256 or SHA-512, through
// SshKexHash / @p is512.
//   K1 = HASH(K || H || X || session_id)   (X = label byte); Ki+1 = HASH(K || H || K1..Ki)
//   key = K1 || K2 || ...   For the first KEX session_id == H; on a re-key it is the first KEX's H.
// @p h_len / @p sid_len are the exchange-hash / session-id lengths. When K is a hybrid string it is
// @p k_str_len octets (the KEX hash length). @p out_len up to SSH_KDF_MAX.
void ssh_kdf_derive(const SshKdfInputs *in, char label, uint8_t *out, size_t out_len)
{
    if (out_len > SSH_KDF_MAX)
    {
        out_len = SSH_KDF_MAX; // bounded: every negotiated algorithm needs <= 64 B today
    }
    uint8_t *work = in->work + SSH_KDF_OFF_HASH;
    uint8_t *acc = in->work + SSH_KDF_OFF_ACC; // K1 || K2 || ... accumulated for the chain hash
    size_t have = 0;

    SshKexHashV.init_args.is512 = in->is512;
    SshKexHash.init(work);
    const size_t blk = SshKexHashV.len;       // 32 or 64, the bound hash's own length
    const size_t k_str_len = SshKexHashV.len; // a hybrid K is one HASH output wide
    hash_K(work, in->K_be, in->k_is_string, k_str_len);
    hash_bytes(work, in->H, in->h_len);
    uint8_t lbl = (uint8_t)label;
    hash_bytes(work, &lbl, 1);
    hash_bytes(work, in->session_id, in->sid_len);
    SshKexHashV.final_args.out = acc; // acc[0..blk-1] = K1
    SshKexHash.final(work);
    have = blk;

    // The loop exit through the right operand, have + blk > SSH_KDF_MAX, cannot occur. The value blk is only 32 or 64,
    // the length of the bound hash, and SSH_KDF_MAX is 128, an exact multiple of both. The step above already clamps
    // out_len to <= SSH_KDF_MAX.
    //
    // have grows only in whole steps of blk, from blk. Thus, when have < out_len (<= SSH_KDF_MAX), have is at most
    // SSH_KDF_MAX - blk. This half is then always true.
    while (have < out_len && have + blk <= SSH_KDF_MAX)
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
static void install_direction(SshKeyMat *km, const SshKdfInputs *in, embed_bool c2s, uint8_t cipher_alg,
                              uint8_t mac_alg)
{
    char iv_label = 'B';
    char key_label = 'D';
    char mac_label = 'F';
    uint8_t *chacha_key = km->chacha_key_s2c;
    uint8_t *gcm_ctx = km->gcm_ctx_s2c;
    uint8_t *aes_key = km->aes_key_s2c;
    uint8_t *aes_iv = km->aes_iv_s2c;
    uint8_t *mac_key = km->mac_key_s2c;
    if (c2s)
    {
        iv_label = 'A';
        key_label = 'C';
        mac_label = 'E';
        chacha_key = km->chacha_key_c2s;
        gcm_ctx = km->gcm_ctx_c2s;
        aes_key = km->aes_key_c2s;
        aes_iv = km->aes_iv_c2s;
        mac_key = km->mac_key_c2s;
    }

    if (cipher_alg == SSH_CIPHER_CHACHA20POLY1305)
    {
        // A 512-bit key (K_main || K_header) from the sec 7.2 extension chain; no IV, no MAC key.
        ssh_kdf_derive(in, key_label, chacha_key, PROTOCORE_CHACHAPOLY_KEY_LEN);
        return;
    }

    // The IV field takes the leading bytes of the derived stream, and the KDF copies those bytes.
    ssh_kdf_derive(in, iv_label, aes_iv, PROTOCORE_AES256CTR_CTR_LEN);

    if (cipher_alg == SSH_CIPHER_AES256GCM)
    {
        // RFC 5647: this mode keeps only the schedule. Thus the key goes into aes_key, which GCM does not use for
        // another purpose. It becomes the keyed context, and the step then wipes it. The nonce is the low 12 IV bytes.
        ssh_kdf_derive(in, key_label, aes_key, PROTOCORE_AES256CTR_KEY_LEN);
        AesGcmV.key_args.key = aes_key;
        AesGcm.key_init(gcm_ctx);
        mmgr_buf_zero(aes_key, PROTOCORE_AES256CTR_KEY_LEN);
        return;
    }

    // aes256-ctr keeps the raw key and the running counter; the schedule is rebuilt per packet in the
    // shared crypto scratch. It is the only cipher that also needs a separate MAC key.
    ssh_kdf_derive(in, key_label, aes_key, PROTOCORE_AES256CTR_KEY_LEN);
    ssh_kdf_derive(in, mac_label, mac_key, ssh_mac_len(mac_alg));
}

void ssh_kex_install_keys(uint8_t i, const SshKdfInputs *in)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    // The exchange hash and this KDF work out of the own bytes of the connection. That is the same borrow as the wire
    // and the packet MAC.
    if (!ssh_pkt_slot_storage(&ssh_pkt[i]))
    {
        return;
    }
    // RFC 4253 sec 7.3: install into the epoch that no direction reads. Thus the live keys continue to decrypt until
    // the NEWKEYS of each direction moves it across.
    SshKeyMat *km = &ssh_keys[i][1u - ssh_sess[i].out.epoch];
    const SshSession *s = &ssh_sess[i]; // the connection holds what its two directions negotiated
    // The work bytes come from the connection, and not from the caller. They exist only after the borrow above. Thus a
    // caller cannot name them.
    SshKdfInputs kin = *in;
    kin.work = ssh_pkt[i].crypto_work;
    // An abandoned re-key leaves the contexts of this epoch in place. Release each before the step writes over its
    // mode. After that, no step can know the old mode.
    if (km->active && km->cipher_mode_c2s == SSH_CIPHER_AES256GCM)
    {
        AesGcm.key_wipe(km->gcm_ctx_c2s);
    }
    if (km->active && km->cipher_mode_s2c == SSH_CIPHER_AES256GCM)
    {
        AesGcm.key_wipe(km->gcm_ctx_s2c);
    }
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
int ssh_pkt_build_disconnect(uint32_t reason_code, const char *desc, size_t desc_len, uint8_t *out, size_t *out_len,
                             size_t cap)
{
    if (out == NULL || out_len == NULL || desc == NULL)
    {
        return -1;
    }
    const size_t need = 13u + desc_len; // 1 msg + 4 reason + 4 desc length + desc + 4 language tag
    if (cap < need)
    {
        return -1; // fail closed: no room for the whole message. Thus build none of it
    }
    size_t o = 0;
    out[o++] = SSH_MSG_DISCONNECT;
    out[o++] = (uint8_t)(reason_code >> 24); // reason code (uint32, big-endian)
    out[o++] = (uint8_t)(reason_code >> 16);
    out[o++] = (uint8_t)(reason_code >> 8);
    out[o++] = (uint8_t)(reason_code);
    out[o++] = (uint8_t)(desc_len >> 24); // description (uint32 length + bytes)
    out[o++] = (uint8_t)(desc_len >> 16);
    out[o++] = (uint8_t)(desc_len >> 8);
    out[o++] = (uint8_t)(desc_len);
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

int ssh_transport_dispatch(uint8_t i, uint8_t msg_type, const uint8_t *payload, size_t len)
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
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner()),
        .cap = SSH_PKT_BUF_SIZE);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = reply))
    {
        return -1; // arena exhausted: fail closed, the caller drops the connection
    }
    size_t n = 0;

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
            static const char desc[] = "key exchange failed";
            size_t dn = 0;
            if (ssh_pkt_build_disconnect(SSH_DISCONNECT_KEY_EXCHANGE_FAILED, desc, sizeof(desc) - 1, reply.buf, &dn,
                                         reply.cap) == 0)
            {
                SshNetworkV.ssh_slot = i;
                SshNetworkV.msg.payload = reply.buf;
                SshNetworkV.msg.len = dn;
                SshNetwork.emit(protocore_ssh_network_span());
            }
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        // RFC 4253 sec 7.1: a party must reply with its own SSH_MSG_KEXINIT, unless the received one is already a
        // reply. An answer to a reply breaks that rule. It also builds I_S again with a new cookie, after the peer
        // hashed the old one.
        PhaseMachineV.kexinit_needs_reply_args.i = i;
        PhaseMachine.kexinit_needs_reply(protocore_ssh_transport_span());
        if (!PhaseMachineV.ok)
        {
            SshTransportV.slot = i;
            protocore_ssh_transport_kex_generate(protocore_ssh_transport_span());
            if (SshTransportV.i32 != 0)
            {
                protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
                return -1;
            }
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return 0;
        }
        SshTransportV.slot = i;
        SshTransportV.out_args.out = reply.buf;
        SshTransportV.out_args.cap = reply.cap;
        protocore_ssh_transport_kexinit_build(protocore_ssh_transport_span());
        n = SshTransportV.out_args.out_len;
        if (SshTransportV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span());
        SshTransportV.slot = i;
        protocore_ssh_transport_kex_generate(protocore_ssh_transport_span());
        if (SshTransportV.i32 != 0)
        {
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            return -1;
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        return 0;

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
            uint8_t newkeys = SSH_MSG_NEWKEYS;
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
            static const char desc[] = "service not available";
            size_t dn = 0;
            if (ssh_pkt_build_disconnect(SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, desc, sizeof(desc) - 1, reply.buf, &dn,
                                         reply.cap) == 0)
            {
                SshNetworkV.ssh_slot = i;
                SshNetworkV.msg.payload = reply.buf;
                SshNetworkV.msg.len = dn;
                SshNetwork.emit(protocore_ssh_network_span());
            }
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

int ssh_transport_service_request(const uint8_t *payload, size_t len, uint8_t *out, size_t *out_len, size_t cap)
{
    if (len < 1 || payload[0] != SSH_MSG_SERVICE_REQUEST)
    {
        return -1;
    }

    size_t off = 1;
    char svc[32];
    if (!read_string(payload, len, &off, svc, sizeof(svc)))
    {
        return -1;
    }
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = svc, .other = "ssh-userauth", .cap = sizeof(svc),
                    .ci = EMBED_FALSE))
    {
        return -1;
    }

    // SERVICE_ACCEPT: byte(6) || string("ssh-userauth")
    static const char name[] = "ssh-userauth";
    uint32_t nl = (uint32_t)(sizeof(name) - 1);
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
embed_bool ssh_kex_shared_secret(const SshKexEphemeral *e, const uint8_t *peer_pub, uint32_t peer_pub_len,
                                 uint8_t k_be[256])
{
    if (e == NULL || peer_pub == NULL)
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
        Curve25519V.x25519_args.scalar = e->priv;
        Curve25519V.x25519_args.point = peer_pub;
        Curve25519V.x25519_args.out = k_be + (256 - 32);
        Curve25519.x25519(e->work);
        // Reject a low-order peer point (all-zero shared secret) - RFC 7748 sec 6.1.
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = k_be + (256 - 32), .other = kSharedSecretZero, .bytes = 32) == 0)
        {
            return EMBED_FALSE;
        }
        return EMBED_TRUE;
    }
    case SSH_KEX_ECDH_NISTP256: {
        // The x coordinate of the shared point goes straight into the last 32 octets of k_be. A refused point leaves
        // k_be all zero.
        if (peer_pub_len != PROTOCORE_ECDSA_P256_PUB_LEN)
        {
            return EMBED_FALSE;
        }
        if (!Ecdsa.ecdh(e->work, peer_pub, e->priv, k_be + (256 - PROTOCORE_ECDSA_P256_COORD_LEN)))
        {
            mmgr_buf_zero(k_be, 256);
            return EMBED_FALSE;
        }
        return EMBED_TRUE;
    }
    case SSH_KEX_DH_GROUP14: {
        protocore_bignum f;
        protocore_bignum x;
        protocore_bignum K;
        BignumV.from_bytes_args.out = &f;
        BignumV.from_bytes_args.bytes = peer_pub;
        BignumV.from_bytes_args.len = peer_pub_len;
        Bignum.from_bytes(e->work);
        BignumV.validate_args.v = &f;
        Bignum.dh_validate(e->work); // ok = valid (1 < f < p-1)
        if (!BignumV.ok)
        {
            return EMBED_FALSE;
        }
        BignumV.from_bytes_args.out = &x;
        BignumV.from_bytes_args.bytes = e->priv;
        BignumV.from_bytes_args.len = 32;
        Bignum.from_bytes(e->work);
        BignumV.expmod_args.out = &K;
        BignumV.expmod_args.base = &f;
        BignumV.expmod_args.exp = &x;
        Bignum.expmod_group14(e->work);
        BignumV.to_bytes_args.bytes = k_be;
        BignumV.to_bytes_args.in = &K;
        Bignum.to_bytes(e->work);
        mmgr_buf_zero(&x, sizeof(x));
        mmgr_buf_zero(&K, sizeof(K));
        return EMBED_TRUE;
    }
#if PROTOCORE_ENABLE_PQC_KEX
    case SSH_KEX_MLKEM768_X25519: {
        // S_REPLY = ciphertext(1088) || Q_S(32). Decaps recovers K_PQ; X25519 gives K_CL. The hybrid's
        // combined secret K = SHA256(K_PQ || K_CL) is a fixed 32-byte string (right-aligned in k_be).
        if (peer_pub_len != MLKEM768_CT_BYTES + 32 || e->work == NULL || e->hybrid_sk == NULL)
        {
            return EMBED_FALSE;
        }
        uint8_t k_pq[32], k_cl[32];
        MlKem.decaps(e->work, e->hybrid_sk, peer_pub, k_pq);
        Curve25519V.x25519_args.scalar = e->priv;
        Curve25519V.x25519_args.point = peer_pub + MLKEM768_CT_BYTES;
        Curve25519V.x25519_args.out = k_cl;
        Curve25519.x25519(e->work);
        // Reject a low-order peer point (all-zero shared secret) - RFC 7748 sec 6.1.
        uint8_t zacc = 0;
        for (int b = 0; b < 32; b++)
        {
            zacc |= k_cl[b];
        }
        if (zacc == 0)
        {
            mmgr_buf_zero(k_pq, sizeof(k_pq));
            mmgr_buf_zero(k_cl, sizeof(k_cl));
            return EMBED_FALSE;
        }
        Sha256.init(e->work);
        Sha256.update(e->work, k_pq, 32);
        Sha256.update(e->work, k_cl, 32);
        Sha256.final(e->work, k_be + (256 - 32));
        mmgr_buf_zero(k_pq, sizeof(k_pq));
        mmgr_buf_zero(k_cl, sizeof(k_cl));
        return EMBED_TRUE;
    }
#endif
#if PROTOCORE_ENABLE_SSH_SNTRUP761
    case SSH_KEX_SNTRUP761_X25519: {
        // S_REPLY = ciphertext(1039) || Q_S(32). Decaps recovers K_PQ; X25519 gives K_CL. The combined
        // secret K = SHA512(K_PQ || K_CL) is a fixed 64-byte string (right-aligned in k_be).
        if (peer_pub_len != PROTOCORE_SNTRUP761_CT_BYTES + 32 || e->work == NULL || e->hybrid_sk == NULL)
        {
            return EMBED_FALSE;
        }
        uint8_t k_pq[PROTOCORE_SNTRUP761_SS_BYTES], k_cl[32];
        Sntrup761.dec(e->work, e->hybrid_sk, peer_pub, k_pq);
        Curve25519V.x25519_args.scalar = e->priv;
        Curve25519V.x25519_args.point = peer_pub + PROTOCORE_SNTRUP761_CT_BYTES;
        Curve25519V.x25519_args.out = k_cl;
        Curve25519.x25519(e->work);
        // Reject a low-order peer point (all-zero shared secret) - RFC 7748 sec 6.1.
        uint8_t zacc = 0;
        for (int b = 0; b < 32; b++)
        {
            zacc |= k_cl[b];
        }
        if (zacc == 0)
        {
            mmgr_buf_zero(k_pq, sizeof(k_pq));
            mmgr_buf_zero(k_cl, sizeof(k_cl));
            return EMBED_FALSE;
        }
        Sha512.init(e->work);
        Sha512.update(e->work, k_pq, sizeof(k_pq));
        Sha512.update(e->work, k_cl, 32);
        Sha512.final(e->work, k_be + (256 - 64));
        mmgr_buf_zero(k_pq, sizeof(k_pq));
        mmgr_buf_zero(k_cl, sizeof(k_cl));
        return EMBED_TRUE;
    }
#endif
    default:
        // A key exchange that this build leaves out has no shared secret.
        break;
    }
    return EMBED_FALSE;
}

embed_bool ssh_pubkey_algo_supported(const char *pk_algo, const uint8_t *blob, uint32_t blob_len)
{
    if (pk_algo == NULL || blob == NULL || blob_len < 4)
    {
        return EMBED_FALSE;
    }
    const char *blob_type = NULL;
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

    const uint32_t tlen = (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = blob_type, .cap = SSH_AUTH_ALGO_MAX);
    return blob_len >= 4u + tlen &&
           (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blob, .width = MMGR_ENDIAN_32) == tlen &&
           EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob + 4, .other = blob_type, .bytes = tlen) == 0;
}

embed_bool ssh_pubkey_blob_valid(const uint8_t *blob, uint32_t blob_len)
{
    embed_bool is_ed = blob_len >= 4 + 11 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob,
                                                        .other = "\x00\x00\x00\x0b"
                                                                 "ssh-ed25519",
                                                        .bytes = 4 + 11) == 0;
    embed_bool is_ecdsa = blob_len >= 4 + 19 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob,
                                                           .other = "\x00\x00\x00\x13"
                                                                    "ecdsa-sha2-nistp256",
                                                           .bytes = 4 + 19) == 0;
    mmgr_span n_be = EMBED_CALL(spat.from, SpatiumCfg,
                                .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_RSA_KEY_BYTES,
                                                                                               protocore_plain_owner()),
                                .cap = PROTOCORE_RSA_KEY_BYTES);
    mmgr_span e_be = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(4, protocore_plain_owner()), .cap = 4);
    mmgr_span ed_pub = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(32, protocore_plain_owner()), .cap = 32);
    mmgr_span ec_pub = EMBED_CALL(spat.from, SpatiumCfg,
                                  .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(
                                      PROTOCORE_ECDSA_P256_PUB_LEN, protocore_plain_owner()),
                                  .cap = PROTOCORE_ECDSA_P256_PUB_LEN);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = n_be) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = e_be) ||
        !EMBED_CALL(spat.ok, SpatiumCfg, .span = ed_pub) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = ec_pub))
    {
        protocore_plain_guard()->buf_release(ec_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(ed_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
        return EMBED_FALSE;
    }
    embed_bool parsed = EMBED_FALSE;
    if (is_ed)
    {
        parsed = parse_ed25519_pubkey(blob, blob_len, ed_pub.buf);
    }
    else if (is_ecdsa)
    {
        parsed = parse_ecdsa_pubkey(blob, blob_len, ec_pub.buf);
    }
    else
    {
        parsed = parse_rsa_pubkey(blob, blob_len, n_be.buf, e_be.buf);
    }
    protocore_plain_guard()->buf_release(ec_pub.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(ed_pub.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
    return parsed;
}

// Verify @p sig over @p signed_data against the public key in @p blob, in the crypto_work of connection @p i. The key
// type comes from the blob; @p pk_algo only steers the RSA signature hash (RFC 8332).
embed_bool ssh_pubkey_verify(uint8_t i, const char *pk_algo, const uint8_t *blob, uint32_t blob_len, const uint8_t *sig,
                             uint32_t sig_len, const uint8_t *signed_data, size_t signed_len)
{
    if (i >= MAX_SSH_CONNS)
    {
        return EMBED_FALSE;
    }
    embed_bool is_ed = blob_len >= 4 + 11 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob,
                                                        .other = "\x00\x00\x00\x0b"
                                                                 "ssh-ed25519",
                                                        .bytes = 4 + 11) == 0;
    embed_bool is_ecdsa = blob_len >= 4 + 19 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = blob,
                                                           .other = "\x00\x00\x00\x13"
                                                                    "ecdsa-sha2-nistp256",
                                                           .bytes = 4 + 19) == 0;
    // Borrowed for this dispatch and not carried on the worker stack. This sits on the deepest
    // call chain in the library (dispatch -> auth -> ed25519 verify -> ed_add). Thus the key material
    // and the signature staging buffer are what drive the worker stack requirement.
    mmgr_span n_be = EMBED_CALL(spat.from, SpatiumCfg,
                                .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_RSA_KEY_BYTES,
                                                                                               protocore_plain_owner()),
                                .cap = PROTOCORE_RSA_KEY_BYTES);
    mmgr_span e_be = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(4, protocore_plain_owner()), .cap = 4);
    mmgr_span ed_pub = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(32, protocore_plain_owner()), .cap = 32);
    mmgr_span ec_pub = EMBED_CALL(spat.from, SpatiumCfg,
                                  .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(
                                      PROTOCORE_ECDSA_P256_PUB_LEN, protocore_plain_owner()),
                                  .cap = PROTOCORE_ECDSA_P256_PUB_LEN);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = n_be) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = e_be) ||
        !EMBED_CALL(spat.ok, SpatiumCfg, .span = ed_pub) || !EMBED_CALL(spat.ok, SpatiumCfg, .span = ec_pub))
    {
        protocore_plain_guard()->buf_release(ec_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(ed_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
        return EMBED_FALSE;
    }
    embed_bool parsed = EMBED_FALSE;
    if (is_ed)
    {
        parsed = parse_ed25519_pubkey(blob, blob_len, ed_pub.buf);
    }
    else if (is_ecdsa)
    {
        parsed = parse_ecdsa_pubkey(blob, blob_len, ec_pub.buf);
    }
    else
    {
        parsed = parse_rsa_pubkey(blob, blob_len, n_be.buf, e_be.buf);
    }
    if (!parsed)
    {
        protocore_plain_guard()->buf_release(ec_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(ed_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
        return EMBED_FALSE;
    }

    // For RSA, the algorithm name of the client selects the signature hash (RFC 8332), and not the key blob. The name
    // rsa-sha2-512 -> SHA-512, and SHA-256 for each other name.
    protocore_rsa_hash rh = PROTOCORE_RSA_HASH_SHA256;
    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = pk_algo, .other = SSH_RSA_SIG_ALG_SHA512,
                   .cap = SSH_AUTH_ALGO_MAX, .ci = EMBED_FALSE))
    {
        rh = PROTOCORE_RSA_HASH_SHA512;
    }
    if (!ssh_pkt_slot_storage(&ssh_pkt[i]))
    {
        protocore_plain_guard()->buf_release(ec_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(ed_pub.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
        protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
        return EMBED_FALSE;
    }
    uint8_t *work = ssh_pkt[i].crypto_work;
    embed_bool sig_ok = EMBED_FALSE;
    if (is_ed)
    {
        embed_bool ed25519_ok = Ed25519.verify(work, ed_pub.buf, signed_data, signed_len, sig);
        sig_ok = sig_len == 64 && ed25519_ok;
    }
    else if (is_ecdsa)
    {
        mmgr_span ec_sig = EMBED_CALL(spat.from, SpatiumCfg,
                                      .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(
                                          PROTOCORE_ECDSA_P256_SIG_LEN, protocore_plain_owner()),
                                      .cap = PROTOCORE_ECDSA_P256_SIG_LEN);
        sig_ok = EMBED_CALL(spat.ok, SpatiumCfg, .span = ec_sig) && parse_ecdsa_sig(sig, sig_len, ec_sig.buf) &&
                 Ecdsa.verify(work, ec_pub.buf, signed_data, signed_len, ec_sig.buf);
        protocore_plain_guard()->buf_release(ec_sig.buf, protocore_plain_owner());
    }
    else
    {
        RsaV.verify_args.n = n_be.buf;
        RsaV.verify_args.e = e_be.buf;
        RsaV.verify_args.msg = signed_data;
        RsaV.verify_args.msg_len = signed_len;
        RsaV.verify_args.sig = sig;
        RsaV.verify_args.sig_len = sig_len;
        RsaV.verify_args.hash = rh;
        Rsa.verify(work);
        sig_ok = RsaV.ok;
    }
    protocore_plain_guard()->buf_release(ec_pub.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(ed_pub.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(e_be.buf, protocore_plain_owner());
    protocore_plain_guard()->buf_release(n_be.buf, protocore_plain_owner());
    return sig_ok;
}

// ---------------------------------------------------------------------------
// Key re-exchange (RFC 4253 sec 9)
// ---------------------------------------------------------------------------

// The volume budget (packet count) or the time budget since the last KEX can run out while no re-key is in progress.
// Then send a new KEXINIT. Thus a session with a long life or high throughput re-keys in place, and does not drop at
// the sequence-number wrap. The KEXINIT dispatch carries it on.
void ssh_transport_key_re_exchange(uint8_t i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    const SshSession *s = &ssh_sess[i];
    PhaseMachineV.admits_rekey_args.i = i;
    PhaseMachine.admits_rekey(protocore_ssh_transport_span());
    if (!PhaseMachineV.ok)
    {
        return;
    }
    uint32_t elapsed = Clock.ms - s->last_kex_ms;
    SshTransportV.rekey.seq_send = ssh_pkt[i].seq_no_send;
    SshTransportV.rekey.seq_recv = ssh_pkt[i].seq_no_recv;
    SshTransportV.rekey.elapsed_ms = elapsed;
    SshTransportV.rekey.pkt_threshold = SSH_REKEY_PACKET_THRESHOLD;
    SshTransportV.rekey.time_threshold_ms = SSH_REKEY_TIME_MS;
    protocore_ssh_transport_rekey_due(protocore_ssh_transport_span());
    if (!SshTransportV.ok)
    {
        return;
    }
    uint8_t *buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_secure_owner());
    size_t n = 0;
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
int ssh_transport_version_exchange_recv(uint8_t i, const uint8_t *buf, size_t n, size_t *off)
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
    const size_t consumed = SshTransportV.pkt.consumed;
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
