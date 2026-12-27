// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tls13_rpk.c
 * @brief The RFC 7250 RawPublicKey credential (see tls13_rpk.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_TLS_RPK

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/tls/tls13_rpk/tls13_rpk.h"

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_word protocore_tls13_rpk_ed25519_spki(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *pub)
{
    (void)work;

    // DER SubjectPublicKeyInfo for id-Ed25519 (RFC 8410 sec 4): a fixed 12-byte prefix - SEQUENCE
    // { SEQUENCE { OID 1.3.101.112 } , BIT STRING (33, 0 unused) } - then the 32-byte public key.
    static const embed_u8 PREFIX[12] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    if (cap < PROTOCORE_TLS13_ED25519_SPKI_LEN)
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = PREFIX, .bytes = EMBED_SIZEOF(PREFIX));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + EMBED_SIZEOF(PREFIX), .src = pub, .bytes = 32);
    return PROTOCORE_TLS13_ED25519_SPKI_LEN;
}

embed_bool protocore_tls13_rpk_ed25519_from_spki(const embed_u8 *work, const embed_u8 *spki, embed_word len,
                                                 const embed_u8 **pub)
{
    (void)work;

    static const embed_u8 PREFIX[12] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    if (len != PROTOCORE_TLS13_ED25519_SPKI_LEN ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = spki, .other = PREFIX, .bytes = EMBED_SIZEOF(PREFIX)) != 0)
    {
        return EMBED_FALSE;
    }
    *pub = spki + EMBED_SIZEOF(PREFIX);
    return EMBED_TRUE;
}

embed_word protocore_tls13_rpk_build_certificate(const embed_u8 *work, embed_u8 *out, embed_word cap,
                                                 const embed_u8 *ed25519_pub)
{

    embed_u8 spki[PROTOCORE_TLS13_ED25519_SPKI_LEN];
    embed_word tls13_rpk_n = Tls13Rpk.ed25519_spki(work, spki, EMBED_SIZEOF(spki), ed25519_pub);
    if (!tls13_rpk_n)
    {
        return 0;
    }
    Tls13MsgV.build_certificate_args.out = out;
    Tls13MsgV.build_certificate_args.cap = cap;
    Tls13MsgV.build_certificate_args.cert_der = spki;
    Tls13MsgV.build_certificate_args.cert_len = EMBED_SIZEOF(spki);
    Tls13Msg.build_certificate(work);
    return Tls13MsgV.n;
}

#endif // PROTOCORE_ENABLE_TLS_RPK
