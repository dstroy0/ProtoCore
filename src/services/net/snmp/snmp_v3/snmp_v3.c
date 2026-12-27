// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_v3.c
 * @brief SNMPv3 and USM (RFC 3412 sec 6, RFC 3414) - implementation. See snmp_v3.h.
 */

#include "services/net/snmp/snmp_v3/snmp_v3.h"
#include "cellularum_laboro/cellularum_laboro.h" // cellul.len / cellul.copy
#include "memoria_operor/memoria_operor.h"       // memor.cpy / memor.set / memor.cmp
#include "server/core/worker/worker.h"           // The persistent end that holds the key material of this module.

#if PROTOCORE_ENABLE_SNMP_V3

#include "endian/endian.h" // endian.wr32be: the big-endian fields of the IV and the salt
#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"
#include "services/net/snmp/snmp_crypto/snmp_crypto.h"
#include "src/sha256.h" // sha256: HMAC-SHA-256

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_SNMP_TRAP
#include "network_drivers/transport/udp/client/client.h" // UdpClient: the notification out
#include "services/net/snmp/snmp_notify/snmp_notify.h"   // SnmpNotify.build_pdu: the notification PDU
#include "shared/ip/ip.h"                                // Ip.parse: the receiver's address, once
#endif

#if PROTOCORE_HAS_NET_STACK
#include "server/clock/clock.h" // protocore_millis(): the library's clock seam
#include "src/common.h"         // span.eq: the compare in constant time
#endif

// The usmStats subtree, 1.3.6.1.6.3.15.1.1 (RFC 3414 sec 5). Each counter is reported as
// usmStats<n>.0 in a Report PDU.
static const embed_u32 kUsmStatsBase[] = {1, 3, 6, 1, 6, 3, 15, 1, 1};

/** @brief The usmStats counter a Report names (RFC 3414 sec 5). */
EMBED_ENUM_BYTE(UsmStat,
                USM_STAT_NOT_IN_TIME = 2,    ///< usmStatsNotInTimeWindows
                USM_STAT_UNKNOWN_USER = 3,   ///< usmStatsUnknownUserNames
                USM_STAT_UNKNOWN_ENGINE = 4, ///< usmStatsUnknownEngineIDs
                USM_STAT_WRONG_DIGEST = 5,   ///< usmStatsWrongDigests
                USM_STAT_DECRYPT = 6,        ///< usmStatsDecryptionErrors
);

/**
 * @brief The engine's compile-time storage: its identity, its user, its counters, its buffers.
 *
 * All of it BSS. Thus a message costs no heap and none of it lands on a task stack. The working
 * buffers have staggered lifetimes and never alias within one message.
 *
 * @var SnmpV3Storage::engine_id      the authoritative snmpEngineID (RFC 3414 sec 2.4)
 * @var SnmpV3Storage::engine_id_len  how many octets
 * @var SnmpV3Storage::boots          msgAuthoritativeEngineBoots (RFC 3414 sec 2.2.2)
 * @var SnmpV3Storage::user           msgUserName of the configured user
 * @var SnmpV3Storage::auth_key       its localized authentication key (RFC 7860 sec 9.3)
 * @var SnmpV3Storage::priv_key       its localized privacy key
 * @var SnmpV3Storage::auth_set       an authentication password was configured
 * @var SnmpV3Storage::priv_set       a privacy password was configured
 * @var SnmpV3Storage::salt_ctr       the low half of the next msgPrivacyParameters salt
 * @var SnmpV3Storage::stat_unknown_engine  usmStatsUnknownEngineIDs
 * @var SnmpV3Storage::stat_unknown_user    usmStatsUnknownUserNames
 * @var SnmpV3Storage::stat_wrong_digest    usmStatsWrongDigests
 * @var SnmpV3Storage::stat_not_in_time     usmStatsNotInTimeWindows
 * @var SnmpV3Storage::stat_decrypt         usmStatsDecryptionErrors
 * @var SnmpV3Storage::v3_a           the auth-verify copy, then the decrypted ScopedPDU
 * @var SnmpV3Storage::v3_b           the inner response PDU
 * @var SnmpV3Storage::v3_c           the outgoing ScopedPDU
 * @var SnmpV3Storage::v3_d           the privacy ciphertext
 * @var SnmpV3Storage::v3_sec         the msgSecurityParameters SEQUENCE
 * @var SnmpV3Storage::v3_tx          one outgoing notification message
 * @var SnmpV3Storage::mac_work       the working set of the hash, the MAC and the cipher, one at a time
 */
struct SnmpV3Storage
{
    embed_u8 engine_id[SNMP_V3_ENGINEID_MAX];
    embed_word engine_id_len;
    embed_u32 boots;

    char user[SNMP_V3_USER_MAX];
    embed_u8 auth_key[SNMP_USM_KEY_LEN];
    embed_u8 priv_key[SNMP_USM_KEY_LEN];
    embed_bool auth_set;
    embed_bool priv_set;
    embed_u32 salt_ctr;

    embed_u32 stat_unknown_engine;
    embed_u32 stat_unknown_user;
    embed_u32 stat_wrong_digest;
    embed_u32 stat_not_in_time;
    embed_u32 stat_decrypt;

    embed_u8 v3_a[SNMP_MSG_BUF_SIZE];
    embed_u8 v3_b[SNMP_MSG_BUF_SIZE];
    embed_u8 v3_c[SNMP_MSG_BUF_SIZE];
    embed_u8 v3_d[SNMP_MSG_BUF_SIZE];
    embed_u8 v3_sec[256];
    embed_u8 v3_tx[SNMP_MSG_BUF_SIZE];
    embed_u64 mac_work[PROTOCORE_SNMP_USM_WORK / 8u];
};

// Three fields start non-zero; static storage zeroes every counter, key and buffer, which is what
// each of them wants.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SNMP_V3_OFF_CTX 0u
EMBED_STATIC_ASSERT(SNMP_V3_OFF_CTX + EMBED_SIZEOF(struct SnmpV3Storage) <= PROTOCORE_SNMP_V3_BORROW,
                    "PROTOCORE_SNMP_V3_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SNMP_V3_CTX(w)                                                                                                 \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SnmpV3Storage *)(const void *)((w) + SNMP_V3_OFF_CTX),                         \
        default: (struct SnmpV3Storage *)(void *)((w) + SNMP_V3_OFF_CTX))

// The working set of the hash, the MAC and the cipher, as octets.
#define SNMP_V3_MAC(w) ((embed_u8 *)(void *)SNMP_V3_CTX(w)->mac_work)

// The MAC of a message, RFC 7860 sec 4.2.2. It is in the working set, and thus alive up to the next use of that.
static const embed_u8 *message_mac(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    sha256.hmac_begin(SNMP_V3_MAC(work), SNMP_V3_CTX(work)->auth_key, SNMP_USM_KEY_LEN);
    sha256.take(SNMP_V3_MAC(work), msg, len);
    return sha256.hmac_finish(SNMP_V3_MAC(work));
}

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *span; ///< PROTOCORE_SNMP_V3_BORROW persistent bytes
} SnmpV3OwnCtx;
static SnmpV3OwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(snmp_v3_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SNMP_V3_BORROW));
LocusCarcerum(snmp_v3_span_site, MMGR_MAXIMUM_SECURITY(snmp_v3_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_snmp_v3_span(void)
{
    if (s_own.span == EMBED_NULL)
    {
        s_own.span =
            (embed_u8 *)protocore_secure_persist_from(&snmp_v3_span_site.snmp_v3_span_cells, PROTOCORE_SNMP_V3_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        SNMP_V3_CTX(s_own.span)->boots = 1;
        SNMP_V3_CTX(s_own.span)->engine_id_len = 9;
        static const embed_u8 engine_id0[] = {0x80, 0x00, 0xC0, 0xDE, 0x05, 0x01, 0x02, 0x03, 0x04};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SNMP_V3_CTX(s_own.span)->engine_id, .src = engine_id0,
                   .bytes = EMBED_SIZEOF(engine_id0));
    }
    return s_own.span;
}

// v3_sec is a fixed 256 octets and what build_message() packs into it scales with two overridable
// maxima. The msgSecurityParameters SEQUENCE is 4 (tag + back-patched 3-octet length) + 3 +
// SNMP_V3_ENGINEID_MAX + 7 + 7 (two INTEGERs of at most 5 content octets) + 3 + SNMP_V3_USER_MAX +
// 2 + SNMP_V3_AUTH_PARAM_LEN + 2 + SNMP_V3_PRIV_PARAM_LEN. Raising either maximum past that turns
// the encoder's overflow guard into a live path. Thus it is a build error here.
_Static_assert(4 + 3 + SNMP_V3_ENGINEID_MAX + 7 + 7 + 3 + SNMP_V3_USER_MAX + 2 + SNMP_V3_AUTH_PARAM_LEN + 2 +
                       SNMP_V3_PRIV_PARAM_LEN <=
                   EMBED_SIZEOF(((struct SnmpV3Storage *)0)->v3_sec),
               "v3_sec is too small for SNMP_V3_ENGINEID_MAX + SNMP_V3_USER_MAX: raise v3_sec or lower the maxima");

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// msgAuthoritativeEngineTime: seconds since this engine was last re-initialized (RFC 3414 sec 2.2.2).
static embed_u32 v3_uptime_s(void)
{
#if PROTOCORE_HAS_NET_STACK
    return (embed_u32)(Clock.ms / 1000ULL);
#else
    return 0; // no clock in this build; boots and time come through the discovery handshake
#endif
}

void protocore_snmp_v3_init(embed_u8 *work)
{
    const embed_u8 *engine_id = SnmpV3V.engine.engine_id;
    const embed_word engine_id_len = SnmpV3V.engine.engine_id_len;
    if (engine_id && engine_id_len >= 5 && engine_id_len <= SNMP_V3_ENGINEID_MAX)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SNMP_V3_CTX(work)->engine_id, .src = engine_id,
                   .bytes = engine_id_len);
        SNMP_V3_CTX(work)->engine_id_len = engine_id_len;
    }
    SNMP_V3_CTX(work)->user[0] = '\0';
    SNMP_V3_CTX(work)->auth_set = EMBED_FALSE;
    SNMP_V3_CTX(work)->priv_set = EMBED_FALSE;
    SnmpV3V.ok = EMBED_TRUE;
}

// The localized keys depend on the snmpEngineID. Thus they are derived here, once, and not per
// message (RFC 3414 sec 2.6, derivation per RFC 7860 sec 9.3).
void protocore_snmp_v3_set_user(embed_u8 *work)
{
    const char *user = SnmpV3V.user.user;
    const char *auth_pass = SnmpV3V.user.auth_pass;
    const char *priv_pass = SnmpV3V.user.priv_pass;

    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = SNMP_V3_CTX(work)->user, .src = user ? user : "",
                     .cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->user));
    SNMP_V3_CTX(work)->auth_set = auth_pass && auth_pass[0];
    SNMP_V3_CTX(work)->priv_set = priv_pass && priv_pass[0];

    SnmpCryptoV.work = SNMP_V3_MAC(work);
    SnmpCryptoV.key.engine_id = SNMP_V3_CTX(work)->engine_id;
    SnmpCryptoV.key.engine_id_len = SNMP_V3_CTX(work)->engine_id_len;
    if (SNMP_V3_CTX(work)->auth_set)
    {
        SnmpCryptoV.key.password = auth_pass;
        SnmpCryptoV.key.out = SNMP_V3_CTX(work)->auth_key;
        SnmpCrypto.localize_key(work);
    }
    if (SNMP_V3_CTX(work)->priv_set)
    {
        SnmpCryptoV.key.password = priv_pass;
        SnmpCryptoV.key.out = SNMP_V3_CTX(work)->priv_key;
        SnmpCrypto.localize_key(work);
    }
    SnmpV3V.ok = SNMP_V3_CTX(work)->auth_set;
}

void protocore_snmp_v3_set_boots(embed_u8 *work)
{
    SNMP_V3_CTX(work)->boots = SnmpV3V.engine.boots;
    SnmpV3V.ok = EMBED_TRUE;
}

void protocore_snmp_v3_get_boots(embed_u8 *work)
{
    SnmpV3V.u32 = SNMP_V3_CTX(work)->boots;
    SnmpV3V.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// Message helpers
// ---------------------------------------------------------------------------

// Split a ScopedPDU SEQUENCE (RFC 3412 sec 6) into its contextName and the PDU TLV that follows.
// Reads the octets it is given and no engine state.
static embed_bool parse_scoped(const embed_u8 *buf, embed_word len, const embed_u8 **ctxname, embed_word *ctxname_len,
                               const embed_u8 **pdu, embed_word *pdu_len)
{
    BerDec d;
    SnmpBerV.dec = &d;
    SnmpBerV.buf.in = buf;
    SnmpBerV.buf.cap = len;
    SnmpBer.dec_init(protocore_snmp_v3_span());

    SnmpBer.read_header(protocore_snmp_v3_span());
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return EMBED_FALSE;
    }
    SnmpBer.read_header(protocore_snmp_v3_span()); // contextEngineID
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    d.pos += SnmpBerV.vlen;
    SnmpBer.read_header(protocore_snmp_v3_span()); // contextName
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return EMBED_FALSE;
    }
    *ctxname = d.buf + d.pos;
    *ctxname_len = SnmpBerV.vlen;
    d.pos += SnmpBerV.vlen;

    const embed_word pdu_start = d.pos;
    SnmpBer.read_header(protocore_snmp_v3_span()); // the PDU header, which stays part of the TLV
    if (!SnmpBerV.ok)
    {
        return EMBED_FALSE;
    }
    *pdu = buf + pdu_start;
    *pdu_len = (d.pos - pdu_start) + SnmpBerV.vlen;
    return d.ok;
}

// The inner request-id of a plaintext ScopedPDU. Thus a Report can name the request it answers. An
// encrypted msgData has none to read, and reports 0.
static long inner_request_id(const embed_u8 *mdata, embed_word mdata_len, embed_bool priv)
{
    if (priv)
    {
        return 0;
    }
    const embed_u8 *ctxname;
    const embed_u8 *pdu;
    embed_word ctxname_len;
    embed_word pdu_len;
    if (!parse_scoped(mdata, mdata_len, &ctxname, &ctxname_len, &pdu, &pdu_len))
    {
        return 0;
    }
    BerDec d;
    SnmpBerV.dec = &d;
    SnmpBerV.buf.in = pdu;
    SnmpBerV.buf.cap = pdu_len;
    SnmpBer.dec_init(protocore_snmp_v3_span());
    // parse_scoped read this exact header and sized pdu_len as its header octets plus its content,
    // so only the request-id INTEGER below can fail.
    SnmpBer.read_header(protocore_snmp_v3_span());
    if (!SnmpBerV.ok)
    {
        return 0;
    }
    SnmpBer.read_integer(protocore_snmp_v3_span());
    return SnmpBerV.ok ? SnmpBerV.ival : 0;
}

// Wrap an already-built ScopedPDU in a complete SNMPv3Message (RFC 3412 sec 6). With privacy the
// ScopedPDU is encrypted first under the RFC 3826 sec 3.1.2.1 IV and carried as an OCTET STRING;
// with authentication the digest is computed over the finished message with
// msgAuthenticationParameters zeroed, then written back into that field (RFC 7860 sec 4.2.1).
static embed_word build_message(embed_u8 *work, long msg_id, embed_bool auth, embed_bool priv, const embed_u8 *scoped,
                                embed_word scoped_len, embed_u8 *resp, embed_word resp_cap)
{
    const embed_u32 now = v3_uptime_s();
    const embed_u8 *data_ptr = scoped;
    embed_word data_len = scoped_len;
    embed_u8 salt[SNMP_V3_PRIV_PARAM_LEN];

    if (priv)
    {
        // msgPrivacyParameters: snmpEngineBoots and a per-message counter, both big-endian.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = salt, .val = SNMP_V3_CTX(work)->boots,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = salt + 4, .val = ++SNMP_V3_CTX(work)->salt_ctr,
                   .width = MMGR_ENDIAN_32);
        // IV: snmpEngineBoots, snmpEngineTime, then the salt (RFC 3826 sec 3.1.2.1).
        embed_u8 iv[16];
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = iv, .val = SNMP_V3_CTX(work)->boots, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = iv + 4, .val = now, .width = MMGR_ENDIAN_32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = iv + 8, .src = salt, .bytes = SNMP_V3_PRIV_PARAM_LEN);
        if (scoped_len > EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_d))
        {
            return 0;
        }
        SnmpCryptoV.work = SNMP_V3_MAC(work);
        SnmpCryptoV.priv.key = SNMP_V3_CTX(work)->priv_key;
        SnmpCryptoV.priv.iv = iv;
        SnmpCryptoV.priv.in = scoped;
        SnmpCryptoV.priv.out = SNMP_V3_CTX(work)->v3_d;
        SnmpCryptoV.priv.len = scoped_len;
        SnmpCryptoV.priv.encrypt = EMBED_TRUE;
        SnmpCrypto.aes_cfb128(work);
        data_ptr = SNMP_V3_CTX(work)->v3_d;
    }

    // msgSecurityParameters: a SEQUENCE that the message carries inside an OCTET STRING
    // (RFC 3414 sec 2.4).
    BerEnc se;
    SnmpBerV.enc = &se;
    SnmpBerV.buf.out = SNMP_V3_CTX(work)->v3_sec;
    SnmpBerV.buf.cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_sec);
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word ss = SnmpBerV.tlv.token;
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->engine_id; // msgAuthoritativeEngineID
    SnmpBerV.tlv.len = SNMP_V3_CTX(work)->engine_id_len;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.ival = (long)SNMP_V3_CTX(work)->boots; // msgAuthoritativeEngineBoots
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = (long)now; // msgAuthoritativeEngineTime
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = (const embed_u8 *)SNMP_V3_CTX(work)->user; // msgUserName
    SnmpBerV.tlv.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = SNMP_V3_CTX(work)->user, .cap = SNMP_V3_USER_MAX);
    SnmpBer.put_octet_string(work);

    // msgAuthenticationParameters: the field is written as zero octets and the digest lands in it
    // after the message is finished (RFC 7860 sec 4.2.1). zeros stays in scope across the write.
    embed_u8 zeros[SNMP_V3_AUTH_PARAM_LEN];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = zeros, .val = 0, .bytes = EMBED_SIZEOF(zeros));
    embed_word auth_off = 0;
    if (auth)
    {
        auth_off = se.len + 2; // the value follows a tag and a one-octet length, 24 being under 128
        SnmpBerV.tlv.bytes = zeros;
        SnmpBerV.tlv.len = SNMP_V3_AUTH_PARAM_LEN;
    }
    else
    {
        SnmpBerV.tlv.bytes = EMBED_NULL;
        SnmpBerV.tlv.len = 0;
    }
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBer.put_octet_string(work);

    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = priv ? salt : EMBED_NULL; // msgPrivacyParameters
    SnmpBerV.tlv.len = priv ? SNMP_V3_PRIV_PARAM_LEN : 0;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.token = ss;
    SnmpBer.seq_end(work);
    if (!se.ok)
    {
        return 0;
    }
    const embed_word sec_len = se.len;

    // The message itself.
    BerEnc e;
    SnmpBerV.enc = &e;
    SnmpBerV.buf.out = resp;
    SnmpBerV.buf.cap = resp_cap;
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word msg = SnmpBerV.tlv.token;
    SnmpBerV.tlv.ival = SNMP_V3; // msgVersion
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work); // msgGlobalData
    const embed_word hdr = SnmpBerV.tlv.token;
    SnmpBerV.tlv.ival = msg_id; // msgID
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = 65507; // msgMaxSize
    SnmpBer.put_integer(work);
    // msgFlags: authFlag and privFlag, reportableFlag clear on a response (RFC 3412 sec 6.4).
    embed_u8 fl = (embed_u8)((auth ? 0x01 : 0) | (priv ? 0x02 : 0));
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = &fl;
    SnmpBerV.tlv.len = 1;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.ival = 3; // msgSecurityModel: USM (RFC 3414)
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.token = hdr;
    SnmpBer.seq_end(work);

    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->v3_sec;
    SnmpBerV.tlv.len = sec_len;
    SnmpBer.put_octet_string(work);
    const embed_word sec_value_pos = e.len - sec_len;

    // msgData: an encryptedPDU OCTET STRING, or the plaintext ScopedPDU as it stands.
    SnmpBerV.tlv.bytes = data_ptr;
    SnmpBerV.tlv.len = data_len;
    if (priv)
    {
        SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
        SnmpBer.put_octet_string(work);
    }
    else
    {
        SnmpBer.put_raw(work);
    }
    SnmpBerV.tlv.token = msg;
    SnmpBer.seq_end(work);
    if (!e.ok)
    {
        return 0;
    }
    const embed_word total = e.len;

    if (auth)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = resp + sec_value_pos + auth_off, .src = message_mac(work, resp, total),
                   .bytes = SNMP_V3_AUTH_PARAM_LEN);
    }
    return total;
}

// A Report PDU carrying usmStats<stat>.0 = Counter32, wrapped in a v3 message. RFC 3414 sec 4 uses
// it for discovery and RFC 3414 sec 5 names the counters.
static embed_word build_report(embed_u8 *work, long msg_id, embed_bool auth, embed_u32 stat, embed_u32 count,
                               long request_id, embed_u8 *resp, embed_word resp_cap)
{
    embed_u32 oid[11];
    for (int i = 0; i < 9; i++)
    {
        oid[i] = kUsmStatsBase[i];
    }
    oid[9] = stat;
    oid[10] = 0; // the instance subidentifier

    BerEnc e;
    SnmpBerV.enc = &e;
    SnmpBerV.buf.out = SNMP_V3_CTX(work)->v3_b;
    SnmpBerV.buf.cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_b);
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_PDU_REPORT;
    SnmpBer.seq_begin(work);
    const embed_word pdu = SnmpBerV.tlv.token;
    SnmpBerV.tlv.ival = request_id;
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = 0; // error-status
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.ival = 0; // error-index
    SnmpBer.put_integer(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word vbl = SnmpBerV.tlv.token;
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word vb = SnmpBerV.tlv.token;
    SnmpBerV.tlv.arcs = oid;
    SnmpBerV.tlv.arc_count = 11;
    SnmpBer.put_oid(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_SNMP_COUNTER32;
    SnmpBerV.tlv.uval = count;
    SnmpBer.put_uint(work);
    SnmpBerV.tlv.token = vb;
    SnmpBer.seq_end(work);
    SnmpBerV.tlv.token = vbl;
    SnmpBer.seq_end(work);
    SnmpBerV.tlv.token = pdu;
    SnmpBer.seq_end(work);
    if (!e.ok)
    {
        return 0;
    }
    const embed_word pdu_len = e.len;

    // ScopedPDU { contextEngineID = this engine, contextName = "", the Report PDU }.
    BerEnc sc;
    SnmpBerV.enc = &sc;
    SnmpBerV.buf.out = SNMP_V3_CTX(work)->v3_c;
    SnmpBerV.buf.cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_c);
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word s = SnmpBerV.tlv.token;
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->engine_id;
    SnmpBerV.tlv.len = SNMP_V3_CTX(work)->engine_id_len;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.bytes = EMBED_NULL;
    SnmpBerV.tlv.len = 0;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->v3_b;
    SnmpBerV.tlv.len = pdu_len;
    SnmpBer.put_raw(work);
    SnmpBerV.tlv.token = s;
    SnmpBer.seq_end(work);
    if (!sc.ok)
    {
        return 0;
    }

    return build_message(work, msg_id, auth, EMBED_FALSE, SNMP_V3_CTX(work)->v3_c, sc.len, resp, resp_cap);
}

// ---------------------------------------------------------------------------
// Message processing
// ---------------------------------------------------------------------------

void protocore_snmp_v3_process(embed_u8 *work)
{
    const embed_u8 *req = SnmpV3V.msg.req;
    const embed_word req_len = SnmpV3V.msg.req_len;
    embed_u8 *resp = SnmpV3V.msg.resp;
    const embed_word resp_cap = SnmpV3V.msg.resp_cap;
    SnmpV3V.n = 0;
    SnmpV3V.ok = EMBED_FALSE;

    BerDec d;
    SnmpBerV.dec = &d;
    SnmpBerV.buf.in = req;
    SnmpBerV.buf.cap = req_len;
    SnmpBer.dec_init(work);
    SnmpBer.read_header(work);
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return;
    }
    SnmpBer.read_integer(work); // msgVersion
    if (!SnmpBerV.ok || SnmpBerV.ival != SNMP_V3)
    {
        return;
    }

    // msgGlobalData (RFC 3412 sec 6).
    SnmpBer.read_header(work);
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return;
    }
    SnmpBer.read_integer(work); // msgID
    if (!SnmpBerV.ok)
    {
        return;
    }
    const long msg_id = SnmpBerV.ival;
    SnmpBer.read_integer(work); // msgMaxSize, which this responder does not shrink to
    if (!SnmpBerV.ok)
    {
        return;
    }
    SnmpBer.read_header(work); // msgFlags
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING || SnmpBerV.vlen < 1)
    {
        return;
    }
    const embed_u8 flags = d.buf[d.pos];
    d.pos += SnmpBerV.vlen;
    SnmpBer.read_integer(work);             // msgSecurityModel
    if (!SnmpBerV.ok || SnmpBerV.ival != 3) // USM only (RFC 3414)
    {
        return;
    }
    const embed_bool req_auth = flags & 0x01;
    const embed_bool req_priv = flags & 0x02;
    if (req_priv && !req_auth)
    {
        return; // RFC 3412 sec 6.4: privFlag without authFlag is not a defined securityLevel
    }

    // msgSecurityParameters: an OCTET STRING wrapping the USM SEQUENCE (RFC 3414 sec 2.4).
    SnmpBer.read_header(work);
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return;
    }
    const embed_u8 *sec = d.buf + d.pos;
    const embed_word sec_len = SnmpBerV.vlen;
    d.pos += sec_len;

    BerDec sd;
    SnmpBerV.dec = &sd;
    SnmpBerV.buf.in = sec;
    SnmpBerV.buf.cap = sec_len;
    SnmpBer.dec_init(work);
    SnmpBer.read_header(work);
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_SEQUENCE)
    {
        return;
    }
    SnmpBer.read_header(work); // msgAuthoritativeEngineID
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return;
    }
    const embed_u8 *eid = sd.buf + sd.pos;
    const embed_word eid_len = SnmpBerV.vlen;
    sd.pos += eid_len;
    SnmpBer.read_integer(work); // msgAuthoritativeEngineBoots
    if (!SnmpBerV.ok)
    {
        return;
    }
    const long req_boots = SnmpBerV.ival;
    SnmpBer.read_integer(work); // msgAuthoritativeEngineTime
    if (!SnmpBerV.ok)
    {
        return;
    }
    const long req_time = SnmpBerV.ival;
    SnmpBer.read_header(work); // msgUserName
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return;
    }
    const embed_u8 *uname = sd.buf + sd.pos;
    const embed_word uname_len = SnmpBerV.vlen;
    sd.pos += uname_len;
    SnmpBer.read_header(work); // msgAuthenticationParameters
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return;
    }
    const embed_u8 *aparm = sd.buf + sd.pos;
    const embed_word aparm_len = SnmpBerV.vlen;
    const embed_word aparm_off = (embed_word)(aparm - req); // its offset in the message the digest covers
    sd.pos += aparm_len;
    SnmpBer.read_header(work); // msgPrivacyParameters
    if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
    {
        return;
    }
    const embed_u8 *pparm = sd.buf + sd.pos;
    const embed_word pparm_len = SnmpBerV.vlen;
    sd.pos += pparm_len;
    if (!sd.ok)
    {
        return;
    }

    const embed_u8 *mdata = d.buf + d.pos;
    const embed_word mdata_len = req_len - d.pos;

    // Discovery (RFC 3414 sec 4): a request naming an engine this is not is answered with a Report
    // carrying usmStatsUnknownEngineIDs and this engine's snmpEngineID, boots and time.
    const embed_bool engine_match =
        (eid_len == SNMP_V3_CTX(work)->engine_id_len) &&
        (EMBED_CALL(memor.cmp, MemoriaCfg, .src = eid, .other = SNMP_V3_CTX(work)->engine_id, .bytes = eid_len) == 0);
    if (!engine_match)
    {
        SNMP_V3_CTX(work)->stat_unknown_engine++;
        SnmpV3V.n =
            build_report(work, msg_id, EMBED_FALSE, USM_STAT_UNKNOWN_ENGINE, SNMP_V3_CTX(work)->stat_unknown_engine,
                         inner_request_id(mdata, mdata_len, req_priv), resp, resp_cap);
        return;
    }

    if (!req_auth)
    {
        return; // noAuthNoPriv outside discovery is not served
    }

    // usmStatsUnknownUserNames (RFC 3414 sec 5): msgUserName names no configured user.
    if (!SNMP_V3_CTX(work)->auth_set ||
        !(uname_len ==
              EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = SNMP_V3_CTX(work)->user, .cap = SNMP_V3_USER_MAX) &&
          SNMP_V3_CTX(work)->user[0] &&
          EMBED_CALL(memor.cmp, MemoriaCfg, .src = uname, .other = SNMP_V3_CTX(work)->user, .bytes = uname_len) == 0))
    {
        SNMP_V3_CTX(work)->stat_unknown_user++;
        SnmpV3V.n = build_report(work, msg_id, EMBED_FALSE, USM_STAT_UNKNOWN_USER, SNMP_V3_CTX(work)->stat_unknown_user,
                                 0, resp, resp_cap);
        return;
    }

    // Authentication (RFC 7860 sec 4.2.2): the digest is recomputed over the whole message with
    // msgAuthenticationParameters replaced by zero octets, then compared.
    if (aparm_len != SNMP_V3_AUTH_PARAM_LEN || req_len > EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_a))
    {
        SNMP_V3_CTX(work)->stat_wrong_digest++;
        SnmpV3V.n = build_report(work, msg_id, EMBED_FALSE, USM_STAT_WRONG_DIGEST, SNMP_V3_CTX(work)->stat_wrong_digest,
                                 0, resp, resp_cap);
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SNMP_V3_CTX(work)->v3_a, .src = req, .bytes = req_len);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = SNMP_V3_CTX(work)->v3_a + aparm_off, .val = 0,
               .bytes = SNMP_V3_AUTH_PARAM_LEN);
    if (!span.eq(message_mac(work, SNMP_V3_CTX(work)->v3_a, req_len), aparm, SNMP_V3_AUTH_PARAM_LEN))
    {
        SNMP_V3_CTX(work)->stat_wrong_digest++;
        SnmpV3V.n = build_report(work, msg_id, EMBED_FALSE, USM_STAT_WRONG_DIGEST, SNMP_V3_CTX(work)->stat_wrong_digest,
                                 0, resp, resp_cap);
        return;
    }

    // Timeliness (RFC 3414 sec 2.2.3): the boot count must match and the time must fall inside the
    // 150-second window.
    const embed_u32 now = v3_uptime_s();
    long dt = (long)now - req_time;
    if (dt < 0)
    {
        dt = -dt;
    }
    if ((embed_u32)req_boots != SNMP_V3_CTX(work)->boots || dt > 150)
    {
        SNMP_V3_CTX(work)->stat_not_in_time++;
        SnmpV3V.n = build_report(work, msg_id, EMBED_TRUE, USM_STAT_NOT_IN_TIME, SNMP_V3_CTX(work)->stat_not_in_time, 0,
                                 resp, resp_cap);
        return;
    }

    // Privacy: an encryptedPDU is decrypted under the IV of RFC 3826 sec 3.1.2.1, whose salt is the
    // sender's msgPrivacyParameters.
    const embed_u8 *scoped;
    embed_word scoped_len;
    if (req_priv)
    {
        if (!SNMP_V3_CTX(work)->priv_set || pparm_len != SNMP_V3_PRIV_PARAM_LEN)
        {
            SNMP_V3_CTX(work)->stat_decrypt++;
            SnmpV3V.n = build_report(work, msg_id, EMBED_TRUE, USM_STAT_DECRYPT, SNMP_V3_CTX(work)->stat_decrypt, 0,
                                     resp, resp_cap);
            return;
        }
        BerDec md;
        SnmpBerV.dec = &md;
        SnmpBerV.buf.in = mdata;
        SnmpBerV.buf.cap = mdata_len;
        SnmpBer.dec_init(work);
        SnmpBer.read_header(work);
        if (!SnmpBerV.ok || SnmpBerV.tag != (embed_u8)SNMP_TAG_BER_OCTET_STRING)
        {
            return;
        }
        const embed_u8 *ct = md.buf + md.pos;
        const embed_word ct_len = SnmpBerV.vlen;
        if (ct_len > EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_a))
        {
            return;
        }
        embed_u8 iv[16];
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = iv, .val = (embed_u32)req_boots, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = iv + 4, .val = (embed_u32)req_time, .width = MMGR_ENDIAN_32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = iv + 8, .src = pparm, .bytes = SNMP_V3_PRIV_PARAM_LEN);
        SnmpCryptoV.work = SNMP_V3_MAC(work);
        SnmpCryptoV.priv.key = SNMP_V3_CTX(work)->priv_key;
        SnmpCryptoV.priv.iv = iv;
        SnmpCryptoV.priv.in = ct;
        SnmpCryptoV.priv.out = SNMP_V3_CTX(work)->v3_a;
        SnmpCryptoV.priv.len = ct_len;
        SnmpCryptoV.priv.encrypt = EMBED_FALSE;
        SnmpCrypto.aes_cfb128(work);
        scoped = SNMP_V3_CTX(work)->v3_a;
        scoped_len = ct_len;
    }
    else
    {
        scoped = mdata;
        scoped_len = mdata_len;
    }

    // The inner PDU goes to the shared MIB core, authenticated. Thus writes are allowed and the v2c
    // per-binding exceptions apply.
    const embed_u8 *ctxname;
    const embed_u8 *pdu;
    embed_word ctxname_len;
    embed_word pdu_len;
    if (!parse_scoped(scoped, scoped_len, &ctxname, &ctxname_len, &pdu, &pdu_len))
    {
        return;
    }
    SnmpAgentV.pdu.req = pdu;
    SnmpAgentV.pdu.req_len = pdu_len;
    SnmpAgentV.pdu.allow_write = EMBED_TRUE;
    SnmpAgentV.pdu.v2c = EMBED_TRUE;
    SnmpAgentV.pdu.out = SNMP_V3_CTX(work)->v3_b;
    SnmpAgentV.pdu.out_cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_b);
    SnmpAgent.dispatch_pdu(protocore_snmp_agent_span());
    const embed_word rpdu = SnmpAgentV.n;
    if (rpdu == 0)
    {
        return;
    }

    // The response ScopedPDU: this engine's ID, the contextName echoed back, the Response-PDU.
    BerEnc sc;
    SnmpBerV.enc = &sc;
    SnmpBerV.buf.out = SNMP_V3_CTX(work)->v3_c;
    SnmpBerV.buf.cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_c);
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word s = SnmpBerV.tlv.token;
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->engine_id;
    SnmpBerV.tlv.len = SNMP_V3_CTX(work)->engine_id_len;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.bytes = ctxname;
    SnmpBerV.tlv.len = ctxname_len;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->v3_b;
    SnmpBerV.tlv.len = rpdu;
    SnmpBer.put_raw(work);
    SnmpBerV.tlv.token = s;
    SnmpBer.seq_end(work);
    if (!sc.ok)
    {
        return;
    }

    SnmpV3V.n = build_message(work, msg_id, EMBED_TRUE, req_priv, SNMP_V3_CTX(work)->v3_c, sc.len, resp, resp_cap);
    SnmpV3V.ok = (SnmpV3V.n != 0);
}

#if PROTOCORE_ENABLE_SNMP_TRAP

// A v3 notification: authenticated always, encrypted when a privacy password is configured. The
// PDU is the notify module's, the ScopedPDU and the message are this one's. pdu_tag selects the
// SNMPv2-Trap-PDU or the InformRequest-PDU.
static void send_notify(embed_u8 *work, embed_u8 pdu_tag)
{
    SnmpV3V.ok = EMBED_FALSE;
    SnmpV3V.n = 0;
    if (!SNMP_V3_CTX(work)->auth_set)
    {
        return; // a v3 notification carries a digest or it does not leave
    }

    // The notification PDU into the inner-PDU scratch.
    BerEnc e;
    SnmpBerV.enc = &e;
    SnmpBerV.buf.out = SNMP_V3_CTX(work)->v3_b;
    SnmpBerV.buf.cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_b);
    SnmpBer.enc_init(work);
    SnmpNotifyV.buf.enc = &e;
    SnmpNotifyV.pdu.pdu_tag = pdu_tag;
    SnmpNotifyV.pdu.request_id = SnmpV3V.notify.request_id;
    SnmpNotifyV.pdu.trap_oid = SnmpV3V.notify.trap_oid;
    SnmpNotifyV.pdu.trap_oid_len = SnmpV3V.notify.trap_oid_len;
    SnmpNotifyV.pdu.uptime_ticks = v3_uptime_s() * 100; // TimeTicks: hundredths of a second
    SnmpNotifyV.pdu.vbs = SnmpV3V.notify.vbs;
    SnmpNotifyV.pdu.vb_count = SnmpV3V.notify.vb_count;
    SnmpNotify.build_pdu(protocore_snmp_notify_span());
    if (!e.ok)
    {
        return;
    }
    const embed_word pdu_len = e.len;

    // ScopedPDU { contextEngineID = this engine, contextName = "", the notification PDU }.
    BerEnc sc;
    SnmpBerV.enc = &sc;
    SnmpBerV.buf.out = SNMP_V3_CTX(work)->v3_c;
    SnmpBerV.buf.cap = EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_c);
    SnmpBer.enc_init(work);
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_SEQUENCE;
    SnmpBer.seq_begin(work);
    const embed_word s = SnmpBerV.tlv.token;
    SnmpBerV.tlv.tag = (embed_u8)SNMP_TAG_BER_OCTET_STRING;
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->engine_id;
    SnmpBerV.tlv.len = SNMP_V3_CTX(work)->engine_id_len;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.bytes = EMBED_NULL;
    SnmpBerV.tlv.len = 0;
    SnmpBer.put_octet_string(work);
    SnmpBerV.tlv.bytes = SNMP_V3_CTX(work)->v3_b;
    SnmpBerV.tlv.len = pdu_len;
    SnmpBer.put_raw(work);
    SnmpBerV.tlv.token = s;
    SnmpBer.seq_end(work);
    if (!sc.ok)
    {
        return;
    }

    const embed_word len = build_message(work, (long)SnmpV3V.notify.request_id, SNMP_V3_CTX(work)->auth_set,
                                         SNMP_V3_CTX(work)->priv_set, SNMP_V3_CTX(work)->v3_c, sc.len,
                                         SNMP_V3_CTX(work)->v3_tx, EMBED_SIZEOF(SNMP_V3_CTX(work)->v3_tx));
    SnmpV3V.n = len;
    if (len == 0)
    {
        return;
    }
    protocore_ip dst = {PROTOCORE_IP_NONE, {0}};
    IpV.args.text = SnmpV3V.notify.dst_ip;
    IpV.args.out = &dst;
    Ip.parse(work);
    if (!IpV.ok)
    {
        return;
    }
    UdpClientV.dst = &dst;
    UdpClientV.dst_port = SnmpV3V.notify.port;
    UdpClientV.data = SNMP_V3_CTX(work)->v3_tx;
    UdpClientV.len = len;
    UdpClient.sendto(protocore_udp_client_span());
    SnmpV3V.ok = UdpClientV.ok;
}

// SNMPv2-Trap-PDU in a v3 message (RFC 3416 sec 4.2.6): unacknowledged. Thus the request-id is
// informational and the caller may leave it at whatever it last set.
void protocore_snmp_v3_trap(embed_u8 *work)
{
    send_notify(work, (embed_u8)SNMP_TAG_SNMP_PDU_TRAPV2);
}

// InformRequest-PDU in a v3 message (RFC 3416 sec 4.2.7): confirmed. Thus the caller owns the
// request-id the receiver's Response-PDU echoes and retransmits until that Response arrives.
void protocore_snmp_v3_inform(embed_u8 *work)
{
    send_notify(work, (embed_u8)SNMP_TAG_SNMP_PDU_INFORM);
}

#endif // PROTOCORE_ENABLE_SNMP_TRAP

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SnmpV3Vars SnmpV3V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP_V3
