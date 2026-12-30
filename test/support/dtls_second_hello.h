// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The second ClientHello of the DTLS cookie exchange, for each test that drives the server past it.

#ifndef PROTOCORE_TEST_DTLS_SECOND_HELLO_H
#define PROTOCORE_TEST_DTLS_SECOND_HELLO_H

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_handshake/dtls_handshake.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "server/clock/clock.h"
#include "src/sha256.h"
#include <unity.h>

// Write a number of 16 bits at @p out.
static inline void dtls_put16(embed_u8 *out, embed_word value)
{
    out[0] = (embed_u8)(value >> 8); // explicit casts: one octet each
    out[1] = (embed_u8)value;
}

// Make the second ClientHello out of the first one, in its place (RFC 9147 sec 5.1). The cookie exchange needs no state
// on the server. Thus the key of the server is all that a test needs for a cookie. @p tr gets the transcript up to this
// message. The result is the length of the message, whose message_seq is 1.
static inline embed_word dtls_second_hello(const embed_u8 *key, embed_u8 *ch, embed_word len, const embed_u8 *addr,
                                           embed_word addr_len, embed_u8 *tr)
{
    embed_u8 payload[33];
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_u8 msg[256];
    static EMBED_ALIGN(IDEMIP_ALIGN) embed_u8 hash[IDEMIP_SHA256_STREAM_BYTES];
    sha256.begin(hash);
    sha256.take(hash, ch, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload, .src = sha256.finish(hash), .bytes = 32);
    payload[32] = 0u; // the first ClientHello has the share of X25519
    const embed_word cookie_len = DtlsHandshake.cookie_make(
        EMBED_NULL, hash, key, Clock.ms, payload, EMBED_SIZEOF(payload), addr, addr_len, cookie, EMBED_SIZEOF(cookie));
    TEST_ASSERT_TRUE(cookie_len > 0u);

    sha256.begin(tr);
    Tls13MsgV.build_message_hash_args.out = msg;
    Tls13MsgV.build_message_hash_args.cap = EMBED_SIZEOF(msg);
    Tls13MsgV.build_message_hash_args.ch1_hash = payload;
    Tls13Msg.build_message_hash(EMBED_NULL);
    sha256.take(tr, msg, Tls13MsgV.n);
    Tls13MsgV.build_hello_retry_request_args.out = msg;
    Tls13MsgV.build_hello_retry_request_args.cap = EMBED_SIZEOF(msg);
    Tls13MsgV.build_hello_retry_request_args.session_id = EMBED_NULL;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = 0u;
    Tls13MsgV.build_hello_retry_request_args.selected_group = 0u;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = cookie;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = cookie_len;
    Tls13MsgV.build_hello_retry_request_args.dtls = EMBED_TRUE;
    Tls13Msg.build_hello_retry_request(EMBED_NULL);
    sha256.take(tr, msg, Tls13MsgV.n);

    // The extensions are the last field of the ClientHello. Their length is at octet 46 of these messages.
    const embed_word whole = len + 6u + cookie_len;
    dtls_put16(ch + len, 0x002cu);
    dtls_put16(ch + len + 2u, cookie_len + 2u);
    dtls_put16(ch + len + 4u, cookie_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ch + len + 6u, .src = cookie, .bytes = cookie_len);
    dtls_put16(ch + 46u, whole - 48u);
    dtls_put16(ch + 2u, whole - 4u);
    sha256.take(tr, ch, whole);
    return whole;
}

#endif // PROTOCORE_TEST_DTLS_SECOND_HELLO_H
