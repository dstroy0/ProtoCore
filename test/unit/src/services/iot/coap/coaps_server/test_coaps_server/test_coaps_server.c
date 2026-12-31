// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h"
#include "network_drivers/presentation/security/dtls/dtls_handshake/dtls_handshake.h"
#include "network_drivers/presentation/security/dtls/dtls_record/dtls_record.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/transport/udp/server/server.h" // UdpListener: what the server binds and what drains it
#include "server/clock/clock.h"
#include "server/core/worker/worker.h"
#include "services/iot/coap/coap/coap.h"
#include "services/iot/coap/coaps_server/coaps_server.h"
#include "shared/octets/octets.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

static embed_u8 dtls_handshake_work[16]; // the borrow an entry takes; DtlsHandshake never reads it

static embed_u8 dtls_record_work[16]; // the borrow an entry takes; DtlsRecord never reads it

static embed_u8 tw[4096];
static embed_u8 tw_tr[4096];

static const embed_u8 SERVER_ED_SEED[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static const embed_u8 CLIENT_X25519_PRIV[32] = {0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                                                0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                                                0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22};
static const embed_u8 SERVER_COOKIE_KEY[32] = {0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
                                               0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71,
                                               0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b};

static void h_temp(const CoapRequest *req, CoapResponse *resp)
{
    (void)req;
    resp->code = (embed_u8)COAP_RSP_CONTENT;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp->payload), .src = ("hi"), .bytes = (2));
    resp->payload_len = 2;
    resp->content_format = COAP_CF_TEXT;
}

static embed_u32 g_ms = 0;
static embed_u32 test_clock()
{
    return g_ms;
}

static embed_u8 g_rng_ctr = 0;
static void test_rng(embed_u8 *out, embed_word len)
{
    for (embed_word i = 0; i < len; i++)
    {
        out[i] = g_rng_ctr++;
    }
}

typedef struct
{
    embed_u8 buf[2048];
    embed_word len;
    char ip[16];
    embed_u16 port;
} OutDg;
// Each arm has the same functions. They reset the capture, take an answer of the server, put one datagram in, and turn
// the loop once.

#if PROTOCORE_HAS_NET_STACK

// The server binds a UdpListener. Thus a datagram goes in through the host UDP driver, and an answer comes out of its
// capture. The target runs the same path.
static void out_reset()
{
    protocore_net_host_udp_reset();
}

// The datagram the server sent to ip:port, oldest first, taken out of the capture.
static embed_bool take_out_for(const char *ip, embed_u16 port, OutDg *dst)
{
    // The count runs the stack and the peer, and the peer takes each datagram that the server sent.
    (void)protocore_net_host_udp_count();
    protocore_net_ip want;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&want), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(want)));
    protocore_net_ip_parse(ip, &want);
    for (embed_word i = 0; i < protocore_net_host_dgram_n; i++)
    {
        const protocore_net_host_dgram *d = &protocore_net_host_dgrams[i];
        if (d->dst_port != port || ((int)!protocore_octets_eq(d->addr, want.bytes, EMBED_SIZEOF(d->addr))))
        {
            continue;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (dst->buf), .src = (d->data), .bytes = (d->len));
        dst->len = d->len;
        dst->port = port;
        embed_word k = 0;
        while (k < EMBED_SIZEOF(dst->ip) - 1 && ip[k])
        {
            dst->ip[k] = ip[k];
            k++;
        }
        dst->ip[k] = 0;
        for (embed_word j = i; j + 1 < protocore_net_host_dgram_n; j++)
        {
            protocore_net_host_dgrams[j] = protocore_net_host_dgrams[j + 1];
        }
        protocore_net_host_dgram_n--;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// One datagram from ip:port into the port the server bound.
static embed_bool ingest_dgram(const embed_u8 *data, embed_word len, const char *ip, embed_u16 port)
{
    return protocore_net_host_udp_deliver(CoapsServerV.bind.port, ip, port, (void *)(embed_address)data, (embed_u16)len)
               ? EMBED_TRUE
               : EMBED_FALSE;
}

// One turn of the loop, in the order of the target. The clock takes its reading first. The listener then empties its
// ring into that of the server, and the server serves it.
static void pump(void)
{
    Clock.millis(Clock.internal);
    UdpListener.poll(protocore_udp_listener_span());
    CoapsServer.poll(protocore_coaps_server_span());
}

#else

// There is no receive path. Thus a datagram goes in through ingest and a reply comes back through the
// sink this suite installs. The sink is where ingest's own refusals become observable.
static OutDg g_out[16];
static int g_out_n = 0;
static void out_reset()
{
    g_out_n = 0;
}
static void out_sink(void *, const embed_u8 *dg, embed_word len, const char *ip, embed_u16 port)
{
    if (g_out_n >= (int)(EMBED_SIZEOF(g_out) / EMBED_SIZEOF(g_out[0])) || len > EMBED_SIZEOF(g_out[0].buf))
    {
        return;
    }
    OutDg *o = &g_out[g_out_n++];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (o->buf), .src = (dg), .bytes = (len));
    o->len = len;
    embed_word k = 0;
    while (k < EMBED_SIZEOF(o->ip) - 1 && ip[k])
    {
        o->ip[k] = ip[k];
        k++;
    }
    o->ip[k] = 0;
    o->port = port;
}

static embed_bool take_out_for(const char *ip, embed_u16 port, OutDg *dst)
{
    for (int i = 0; i < g_out_n; i++)
    {
        if (g_out[i].port == port && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (g_out[i].ip), .other = (ip),
                                                  .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0)
        {
            *dst = g_out[i];
            for (int j = i; j + 1 < g_out_n; j++)
            {
                g_out[j] = g_out[j + 1];
            }
            g_out_n--;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static embed_bool ingest_dgram(const embed_u8 *data, embed_word len, const char *ip, embed_u16 port)
{
    CoapsServerV.dgram.data = data;
    CoapsServerV.dgram.len = len;
    CoapsServerV.dgram.ip = ip;
    CoapsServerV.dgram.port = port;
    CoapsServer.ingest(protocore_coaps_server_span());
    return CoapsServerV.ok;
}

static void pump(void)
{
    Clock.millis(Clock.internal);
    CoapsServer.poll(protocore_coaps_server_span());
}

#endif

static embed_u8 g_server_cert[32];

void setUp()
{
    Coap.reset(protocore_coap_span());
    CoapV.resource.path = "/temp";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_temp;
    Coap.add_resource(protocore_coap_span());
    Clock.src.fn = test_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    g_ms = 0;
    g_rng_ctr = 0;
    out_reset();

    ed25519.public_key(tw, SERVER_ED_SEED, g_server_cert);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&CoapsServerV.identity), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(CoapsServerV.identity)));
    CoapsServerV.identity.cert_der = g_server_cert;
    CoapsServerV.identity.cert_len = 32;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (CoapsServerV.identity.ed25519_seed), .src = (SERVER_ED_SEED),
               .bytes = (32));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (CoapsServerV.identity.cookie_key), .src = (SERVER_COOKIE_KEY),
               .bytes = (32));
    CoapsServerV.identity.rng = test_rng;
    CoapsServerV.bind.port = PROTOCORE_COAPS_PORT;
    CoapsServer.begin(protocore_coaps_server_span());
    TEST_ASSERT_TRUE(CoapsServerV.ok);
#if !PROTOCORE_HAS_NET_STACK
    CoapsServerV.sink.fn = out_sink;
    CoapsServerV.sink.ctx = EMBED_NULL;
    CoapsServer.set_out_sink(protocore_coaps_server_span());
#endif
}
void tearDown()
{
    CoapsServer.stop(protocore_coaps_server_span());
    Clock.src.fn = EMBED_NULL;
    Clock.src.ticks_per_second = 0;
    Clock.set_ms(Clock.internal);
}

typedef struct
{
    embed_u8 *p;
    embed_word n;
} Buf;
static void b8(Buf *b, embed_u8 v)
{
    b->p[b->n++] = v;
}
static void b16(Buf *b, embed_u16 v)
{
    b8(b, (embed_u8)(v >> 8));
    b8(b, (embed_u8)v);
}
static void bmem(Buf *b, const embed_u8 *m, embed_word k)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b->p + b->n), .src = (m), .bytes = (k));
    b->n += k;
}

static embed_word build_client_hello(embed_u8 *out, const embed_u8 client_pub[32], const embed_u8 *cid,
                                     embed_word cid_len)
{
    Buf b = {out, 0};
    b8(&b, 0x01);
    embed_word len_at = b.n;
    b8(&b, 0);
    b8(&b, 0);
    b8(&b, 0);
    b16(&b, 0x0303);
    for (int i = 0; i < 32; i++)
    {
        b8(&b, (embed_u8)(0x30 + i));
    }
    b8(&b, 0x00);
    b8(&b, 0x00);
    b16(&b, 0x0002);
    b16(&b, 0x1301);
    b8(&b, 0x01);
    b8(&b, 0x00);
    embed_word ext_len_at = b.n;
    b16(&b, 0);
    b16(&b, 0x002b);
    b16(&b, 0x0003);
    b8(&b, 0x02);
    b16(&b, 0xFEFC);
    b16(&b, 0x000a);
    b16(&b, 0x0004);
    b16(&b, 0x0002);
    b16(&b, 0x001d);
    b16(&b, 0x000d);
    b16(&b, 0x0004);
    b16(&b, 0x0002);
    b16(&b, 0x0807);
    b16(&b, 0x0033);
    b16(&b, 0x0026);
    b16(&b, 0x0024);
    b16(&b, 0x001d);
    b16(&b, 0x0020);
    bmem(&b, client_pub, 32);
    if (cid)
    {
        b16(&b, 0x0036);
        b16(&b, (embed_u16)(1 + cid_len));
        b8(&b, (embed_u8)cid_len);
        bmem(&b, cid, cid_len);
    }
    embed_u16 ext_len = (embed_u16)(b.n - ext_len_at - 2);
    out[ext_len_at] = (embed_u8)(ext_len >> 8);
    out[ext_len_at + 1] = (embed_u8)ext_len;
    embed_u32 body = (embed_u32)(b.n - len_at - 3);
    out[len_at] = (embed_u8)(body >> 16);
    out[len_at + 1] = (embed_u8)(body >> 8);
    out[len_at + 2] = (embed_u8)body;
    return b.n;
}

static embed_bool sh_keyshare(const embed_u8 *sh, embed_word len, embed_u8 pub[32])
{
    if (len < 44)
    {
        return EMBED_FALSE;
    }
    embed_word o = 4 + 2 + 32;
    embed_u8 sid = sh[o++];
    o += sid;
    o += 2 + 1;
    if (o + 2 > len)
    {
        return EMBED_FALSE;
    }
    embed_word ext_end = o + 2 + ((sh[o] << 8) | sh[o + 1]);
    o += 2;
    while (o + 4 <= ext_end && ext_end <= len)
    {
        embed_u16 et = (embed_u16)((sh[o] << 8) | sh[o + 1]);
        embed_u16 el = (embed_u16)((sh[o + 2] << 8) | sh[o + 3]);
        o += 4;
        if (et == 0x0033 && el >= 4 + 32)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (pub), .src = (sh + o + 4), .bytes = (32));
            return EMBED_TRUE;
        }
        o += el;
    }
    return EMBED_FALSE;
}

static embed_word frag_to_tls(const embed_u8 *payload, embed_word plen, embed_u8 *tls_out)
{
    DtlsHsHeader hh;
    embed_word dtls_handshake_n = DtlsHandshake.header_parse(dtls_handshake_work, payload, plen, &hh);
    if (!dtls_handshake_n || hh.frag_offset != 0 || hh.frag_length != hh.length)
    {
        return 0;
    }
    tls_out[0] = hh.msg_type;
    tls_out[1] = (embed_u8)(hh.length >> 16);
    tls_out[2] = (embed_u8)(hh.length >> 8);
    tls_out[3] = (embed_u8)hh.length;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (tls_out + 4), .src = (hh.fragment), .bytes = (hh.length));
    return 4 + hh.length;
}

static embed_word ct_record_len(const embed_u8 *rec, embed_word avail, embed_word cid_len)
{
    embed_word pre = 1 + ((rec[0] & 0x10) ? cid_len : 0);
    embed_word seq_len = (rec[0] & 0x08) ? 2 : 1;
    embed_word len_off = pre + seq_len;
    embed_word o = len_off + 2;
    embed_word enc = ((embed_word)rec[len_off] << 8) | rec[len_off + 1];
    return (o + enc <= avail) ? o + enc : 0;
}

static embed_word sh_conn_id(const embed_u8 *sh, embed_word len, embed_u8 *cid_out)
{
    if (len < 44)
    {
        return 0;
    }
    embed_word o = 4 + 2 + 32;
    embed_u8 sid = sh[o++];
    o += sid;
    o += 2 + 1;
    if (o + 2 > len)
    {
        return 0;
    }
    embed_word ext_end = o + 2 + ((sh[o] << 8) | sh[o + 1]);
    o += 2;
    while (o + 4 <= ext_end && ext_end <= len)
    {
        embed_u16 et = (embed_u16)((sh[o] << 8) | sh[o + 1]);
        embed_u16 el = (embed_u16)((sh[o + 2] << 8) | sh[o + 3]);
        o += 4;
        if (et == 0x0036 && el >= 1)
        {
            embed_word cl = sh[o];
            if (1 + cl > el || o + 1 + cl > len)
            {
                return 0;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cid_out), .src = (sh + o + 1), .bytes = (cl));
            return cl;
        }
        o += el;
    }
    return 0;
}

// The value of extension @p type in a ServerHello, and its length in @p len_out. EMBED_NULL where it is absent.
static const embed_u8 *sh_extension(const embed_u8 *sh, embed_word len, embed_u16 type, embed_word *len_out)
{
    embed_word at = 4u + 2u + 32u;
    at += 1u + sh[at];  // the session id
    at += 2u + 1u + 2u; // the suite, the compression, the length of the extensions
    while (at + 4u <= len)
    {
        const embed_u16 found = (embed_u16)((sh[at] << 8) | sh[at + 1u]); // Explicit cast: two octets
        *len_out = ((embed_word)sh[at + 2u] << 8) | sh[at + 3u];          // Explicit cast: two octets
        at += 4u;
        if (found == type)
        {
            return sh + at;
        }
        at += *len_out;
    }
    return EMBED_NULL;
}

// One ClientHello of ip:port in one record. The message_seq of the first one is 0, and that of the second one is 1.
static void send_hello(const char *ip, embed_u16 port, const embed_u8 *ch, embed_word len, embed_u16 msg_seq)
{
    embed_u8 frag[512];
    embed_u8 rec[540];
    const embed_u32 body = (embed_u32)(len - 4u); // explicit cast: the message has fewer than 512 octets
    const embed_word whole =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], msg_seq, body, 0, ch + 4, body, frag, EMBED_SIZEOF(frag));
    const embed_word sent = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, msg_seq, frag,
                                                       whole, rec, EMBED_SIZEOF(rec));
    TEST_ASSERT_TRUE(sent > 0u);
    TEST_ASSERT_TRUE(ingest_dgram(rec, sent, ip, port));
}

static embed_u8 g_conns(void)
{
    CoapsServer.active_conns(protocore_coaps_server_span());
    return CoapsServerV.u8;
}

// The cookie exchange of RFC 9147 sec 5.1. The first ClientHello in @p ch goes to the server, and the second one takes
// its place there. The transcript up to the second one is in @p tr. The server has no state for the client after it.
static embed_word hello_with_cookie(const char *ip, embed_u16 port, embed_u8 *ch, embed_word len, embed_u8 *tr)
{
    OutDg dg;
    embed_u8 hrr[512];
    embed_u8 hash[40];
    embed_word value = 0u;
    const embed_u8 before = g_conns();
    send_hello(ip, port, ch, len, 0u);
    pump();
    TEST_ASSERT_EQUAL_UINT8(before, g_conns());
    TEST_ASSERT_TRUE(take_out_for(ip, port, &dg));
    TEST_ASSERT_LESS_OR_EQUAL_size_t(3u * (len + 25u), dg.len); // no more than three times what the client sent
    const embed_word hrr_len = frag_to_tls(dg.buf + 13u, dg.len - 13u, hrr);
    TEST_ASSERT_TRUE(hrr_len > 0u);
    const embed_u8 *const cookie = sh_extension(hrr, hrr_len, 0x002Cu, &value);
    TEST_ASSERT_NOT_NULL(cookie);

    sha256.begin(tw);
    sha256.take(tw, ch, len);
    Tls13MsgV.build_message_hash_args.out = hash;
    Tls13MsgV.build_message_hash_args.cap = EMBED_SIZEOF(hash);
    Tls13MsgV.build_message_hash_args.ch1_hash = sha256.finish(tw);
    Tls13Msg.build_message_hash(tls13_msg_work);
    sha256.begin(tr);
    sha256.take(tr, hash, Tls13MsgV.n);
    sha256.take(tr, hrr, hrr_len);

    Buf b = {ch, len};
    b16(&b, 0x002c);
    b16(&b, (embed_u16)value); // explicit casts: the lengths are those of a message in one datagram
    bmem(&b, cookie, value);
    Buf extensions = {ch, 46};
    b16(&extensions, (embed_u16)(b.n - 48u));
    Buf body = {ch, 2};
    b16(&body, (embed_u16)(b.n - 4u));
    sha256.take(tr, ch, b.n);
    return b.n;
}

// A client whose handshake is at its start: the server sent its flight.
static void ingest_real_client_hello(const char *ip, embed_u16 port)
{
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    len = hello_with_cookie(ip, port, ch, len, tw_tr);
    send_hello(ip, port, ch, len, 1u);
}

static void client_handshake(const char *ip, embed_u16 port, DtlsRecordKeys *cli_app_write,
                             DtlsRecordKeys *cli_app_read, const embed_u8 *client_cid, embed_word client_cid_len,
                             embed_u8 *scid_out, embed_word *scid_len_out)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);

    // The ClientHello goes to the server, and the flight of the server comes back
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub, client_cid, client_cid_len);
    embed_u8 *const tr = tw_tr;
    ch_len = hello_with_cookie(ip, port, ch, ch_len, tr);
    send_hello(ip, port, ch, ch_len, 1u);
    pump();

    OutDg fldg;
    TEST_ASSERT_TRUE(take_out_for(ip, port, &fldg));
    const embed_u8 *flight = fldg.buf;
    embed_word fl = fldg.len;

    // The ServerHello is in the clear
    embed_word off = 0;
    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, fl, &pt);
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    off += rl;
    embed_u8 sh[512];
    embed_word sh_len = frag_to_tls(pt.fragment, pt.frag_len, sh);
    TEST_ASSERT_TRUE(sh_len > 0);
    sha256.take(tr, sh, sh_len);
    embed_u8 server_pub[32];
    TEST_ASSERT_TRUE(sh_keyshare(sh, sh_len, server_pub));

    embed_u8 scid[PROTOCORE_DTLS_CID_MAX];
    embed_word scid_len = client_cid_len ? sh_conn_id(sh, sh_len, scid) : 0;
    if (client_cid_len)
    {
        TEST_ASSERT_TRUE(scid_len > 0);
    }
    if (scid_out && scid_len_out)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (scid_out), .src = (scid), .bytes = (scid_len));
        *scid_len_out = scid_len;
    }

    // The handshake keys come from the shared secret and the transcript
    embed_u8 ecdhe[32];
    (void)x25519.shared(tw, CLIENT_X25519_PRIV, server_pub, ecdhe);
    Tls13KeySchedule cks;
    embed_u8 hh[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = hh, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    static embed_u8 ks_store_372[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_372;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13KsV.step.ch_sh_hash = hh;
    Tls13Ks.handshake(EMBED_NULL);
    DtlsRecordKeys srv_read;
    DtlsRecord.keys_derive(dtls_record_work, &srv_read, DTLS_CIPHER_AES_128_GCM_SHA256, 2, cks.s + TLS13_KS_SERVER_HS);

    // Each protected message of the flight goes into the transcript
    embed_u64 exp_seq = 0;
    while (off < fl)
    {
        embed_word crl = ct_record_len(flight + off, fl - off, client_cid_len);
        TEST_ASSERT_TRUE(crl > 0);
        embed_u8 inner[512];
        DtlsCiphertext info;
        embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &srv_read, exp_seq, flight + off, crl, inner,
                                                         EMBED_SIZEOF(inner), &info, client_cid, client_cid_len);
        TEST_ASSERT_TRUE(dtls_record_ok);
        exp_seq = info.seq + 1;
        off += crl;
        embed_u8 msg[512];
        embed_word mlen = frag_to_tls(inner, info.pt_len, msg);
        TEST_ASSERT_TRUE(mlen > 0);
        sha256.take(tr, msg, mlen);
    }

    // The application secrets, then the Finished of the client
    embed_u8 h_sfin[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h_sfin, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = h_sfin;
    Tls13Ks.master(EMBED_NULL);
    embed_u8 cfin_verify[32];
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.finished_args.base_secret = cks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = h_sfin;
    Tls13KsV.finished_args.out = cfin_verify;
    Tls13Ks.finished_mac(EMBED_NULL);
    embed_u8 cfin[64];
    Tls13MsgV.build_finished_args.out = cfin;
    Tls13MsgV.build_finished_args.cap = EMBED_SIZEOF(cfin);
    Tls13MsgV.build_finished_args.verify_data = cfin_verify;
    Tls13MsgV.build_finished_args.verify_len = 32;
    Tls13Msg.build_finished(tls13_msg_work);
    embed_word cfin_len = Tls13MsgV.n;
    DtlsRecordKeys cli_write;
    DtlsRecord.keys_derive(dtls_record_work, &cli_write, DTLS_CIPHER_AES_128_GCM_SHA256, 2, cks.s + TLS13_KS_CLIENT_HS);
    embed_u8 cfin_frag[80];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, cfin[0], 2, (embed_u32)(cfin_len - 4), 0, cfin + 4,
                                 (embed_u32)(cfin_len - 4), cfin_frag, EMBED_SIZEOF(cfin_frag));
    embed_word cff = dtls_handshake_n;
    embed_u8 cfin_rec[128];
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &cli_write, 0, PROTOCORE_DTLS_CT_HANDSHAKE, cfin_frag, cff,
                                       cfin_rec, EMBED_SIZEOF(cfin_rec), scid_len ? scid : EMBED_NULL, scid_len);
    embed_word cfr = dtls_record_n;
    TEST_ASSERT_TRUE(ingest_dgram(cfin_rec, cfr, ip, port));
    pump();

    // The ACK of the server ends the handshake (RFC 9147 sec 7)
    OutDg ackdg;
    take_out_for(ip, port, &ackdg);

    DtlsRecord.keys_derive(dtls_record_work, cli_app_read, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           cks.s + TLS13_KS_SERVER_AP);
    DtlsRecord.keys_derive(dtls_record_work, cli_app_write, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           cks.s + TLS13_KS_CLIENT_AP);
}

static embed_word client_get_temp(DtlsRecordKeys *w, embed_u64 cseq, embed_u8 *out, embed_word cap, const embed_u8 *cid,
                                  embed_word cid_len)
{
    const embed_u8 coap_get[] = {0x40, 0x01, 0x12, 0x34, 0xB4, 't', 'e', 'm', 'p'};
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, w, cseq, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                                  coap_get, EMBED_SIZEOF(coap_get), out, cap, cid, cid_len);
    return dtls_record_n;
}

static void assert_coap_205(DtlsRecordKeys *r, const OutDg *dg, const embed_u8 *cid, embed_word cid_len)
{
    embed_u8 coap_resp[256];
    DtlsCiphertext info;
    embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, r, 1, dg->buf, dg->len, coap_resp,
                                                     EMBED_SIZEOF(coap_resp), &info, cid, cid_len);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_TRUE(info.pt_len >= 6);
    TEST_ASSERT_EQUAL_UINT8(0x60, coap_resp[0] & 0xF0);
    TEST_ASSERT_EQUAL_UINT8(0x45, coap_resp[1]);
    TEST_ASSERT_EQUAL_UINT8(0x12, coap_resp[2]);
    TEST_ASSERT_EQUAL_UINT8(0x34, coap_resp[3]);
    TEST_ASSERT_EQUAL_MEMORY("hi", coap_resp + info.pt_len - 2, 2);
}

static void test_server_single_peer(void)
{
    DtlsRecordKeys w, r;
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);

    embed_u8 rec[128];
    embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
    pump();

    OutDg dg;
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    assert_coap_205(&r, &dg, EMBED_NULL, 0);
}

// A poll with no room for its outbound datagram does nothing. The datagram stays in the ring, and the next poll with
// room answers it.
static void test_a_full_pool_keeps_the_datagram(void)
{
    DtlsRecordKeys w, r;
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    embed_u8 rec[128];
    const embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));

    void *held[32];
    embed_word count = 0u;
    for (embed_word size = protocore_plain_guard()->buf_available(); size >= 512u && count < 32u;)
    {
        held[count] = protocore_plain_guard()->temporary_buf_alloc(size, protocore_plain_owner());
        if (held[count] != EMBED_NULL)
        {
            count++;
        }
        else
        {
            size /= 2u;
        }
    }
    pump();
    const embed_bool polled = CoapsServerV.ok;
    while (count > 0u)
    {
        count--;
        protocore_plain_guard()->buf_release(held[count], protocore_plain_owner());
    }
    OutDg dg;
    TEST_ASSERT_FALSE(polled);
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
    pump();
    TEST_ASSERT_TRUE(CoapsServerV.ok);
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    assert_coap_205(&r, &dg, EMBED_NULL, 0);
}

static void test_two_peers_routing(void)
{
    DtlsRecordKeys wA, rA, wB, rB;
    client_handshake("10.0.0.5", 40001, &wA, &rA, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    client_handshake("10.0.0.6", 40002, &wB, &rB, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(2, CoapsServerV.u8);

    embed_u8 recA[128], recB[128];
    embed_word nA = client_get_temp(&wA, 0, recA, EMBED_SIZEOF(recA), EMBED_NULL, 0);
    embed_word nB = client_get_temp(&wB, 0, recB, EMBED_SIZEOF(recB), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(recB, nB, "10.0.0.6", 40002));
    TEST_ASSERT_TRUE(ingest_dgram(recA, nA, "10.0.0.5", 40001));
    pump();

    OutDg dgA, dgB;
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dgA));
    TEST_ASSERT_TRUE(take_out_for("10.0.0.6", 40002, &dgB));
    assert_coap_205(&rA, &dgA, EMBED_NULL, 0);
    assert_coap_205(&rB, &dgB, EMBED_NULL, 0);
}

static void test_idle_reap(void)
{
    DtlsRecordKeys w, r;
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);

    g_ms += PROTOCORE_COAPS_IDLE_MS + 1;
    pump();
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, CoapsServerV.u8);
}

static void test_pto_retransmit_driven_by_poll(void)
{
    ingest_real_client_hello("10.0.0.7", 40003);
    pump();

    OutDg f1;
    TEST_ASSERT_TRUE(take_out_for("10.0.0.7", 40003, &f1));

    g_ms += PROTOCORE_DTLS_PTO_INITIAL_MS - 1;
    pump();
    OutDg none;
    TEST_ASSERT_FALSE(take_out_for("10.0.0.7", 40003, &none));

    g_ms += 1;
    pump();
    OutDg f2;
    TEST_ASSERT_TRUE(take_out_for("10.0.0.7", 40003, &f2));
    TEST_ASSERT_TRUE(f2.len > 0);
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);
}

// A client with a connection ID, after its handshake from @p ip and @p port.
typedef struct
{
    DtlsRecordKeys write;
    DtlsRecordKeys read;
    embed_u8 cid[PROTOCORE_DTLS_CID_MAX]; // the ID of the server, in each record of the client
    embed_word cid_len;
    embed_u64 seq; // the number of the next record of the client
} CidClient;
static const embed_u8 CLIENT_CID[3] = {0xC1, 0xC2, 0xC3};
static CidClient g_client;

static void cid_client_up(const char *ip, embed_u16 port)
{
    g_client.seq = 0u;
    client_handshake(ip, port, &g_client.write, &g_client.read, CLIENT_CID, EMBED_SIZEOF(CLIENT_CID), g_client.cid,
                     &g_client.cid_len);
    TEST_ASSERT_TRUE(g_client.cid_len > 0u);
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
}

// The client asks for the temperature from ip:port.
static void cid_client_asks(const char *ip, embed_u16 port)
{
    embed_u8 rec[128];
    const embed_word n =
        client_get_temp(&g_client.write, g_client.seq++, rec, EMBED_SIZEOF(rec), g_client.cid, g_client.cid_len);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, ip, port));
    pump();
}

// The datagram is one message behind the handshake, which the client must acknowledge. @p seq gets its record number.
static void assert_message(const OutDg *dg, embed_u64 *seq)
{
    embed_u8 plain[64];
    DtlsCiphertext info;
    TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &g_client.read, 0u, dg->buf, dg->len, plain,
                                          EMBED_SIZEOF(plain), &info, CLIENT_CID, EMBED_SIZEOF(CLIENT_CID)));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_HANDSHAKE, info.content_type);
    *seq = info.seq;
}

// The client acknowledges the record @p number of the server from ip:port.
static void cid_client_acks(embed_u64 number, const char *ip, embed_u16 port)
{
    embed_u8 body[32];
    embed_u8 rec[64];
    const DtlsRecordNumber named = {.epoch = 3u, .seq = number};
    const embed_word len = DtlsHandshake.ack_build(dtls_handshake_work, &named, 1u, body, EMBED_SIZEOF(body));
    const embed_word n = DtlsRecord.protect(dtls_record_work, &g_client.write, g_client.seq++, PROTOCORE_DTLS_CT_ACK,
                                            body, len, rec, EMBED_SIZEOF(rec), g_client.cid, g_client.cid_len);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, ip, port));
    pump();
}

// RFC 9147 sec 11: "DTLS implementations MUST NOT update the address they send to in response to packets from a
// different address unless they first perform some reachability test". The replies stay at the old address, and a
// message that needs an ACK goes to the new one. The ACK of it from there moves the peer. The port alone can change,
// and the address alone can change.
static void test_rfc9147_s11_a_new_address_needs_a_test(void)
{
    static const char *const NEW_IP[2] = {"10.9.9.9", "10.0.0.5"};
    static const embed_u16 NEW_PORT[2] = {40001u, 55555u};
    for (embed_word i = 0u; i < 2u; i++)
    {
        OutDg dg;
        embed_u64 test = 0u;
        cid_client_up("10.0.0.5", 40001);
        cid_client_asks(NEW_IP[i], NEW_PORT[i]);
        TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
        assert_coap_205(&g_client.read, &dg, CLIENT_CID, EMBED_SIZEOF(CLIENT_CID));
        TEST_ASSERT_TRUE(take_out_for(NEW_IP[i], NEW_PORT[i], &dg));
        assert_message(&dg, &test);
        TEST_ASSERT_FALSE(take_out_for(NEW_IP[i], NEW_PORT[i], &dg));

        cid_client_acks(test, NEW_IP[i], NEW_PORT[i]);
        // The message was a KeyUpdate. Thus the server has its next keys, and the client follows with the next request.
        cid_client_asks(NEW_IP[i], NEW_PORT[i]);
        TEST_ASSERT_TRUE(take_out_for(NEW_IP[i], NEW_PORT[i], &dg));
        TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
        TEST_ASSERT_EQUAL_UINT8(1, g_conns());
        CoapsServer.stop(protocore_coaps_server_span());
        setUp();
    }
}

// An ACK that names a copy for one address proves nothing about another one. The copies that the timer sends go to the
// address of the connection.
static void test_a_test_is_for_one_address(void)
{
    OutDg dg;
    embed_u64 first = 0u;
    embed_u64 second = 0u;
    cid_client_up("10.0.0.5", 40001);
    cid_client_asks("10.9.9.9", 55555);
    TEST_ASSERT_TRUE(take_out_for("10.9.9.9", 55555, &dg));
    assert_message(&dg, &first);
    cid_client_asks("10.8.8.8", 55555);
    TEST_ASSERT_TRUE(take_out_for("10.8.8.8", 55555, &dg));
    assert_message(&dg, &second);
    out_reset();
    g_ms += PROTOCORE_DTLS_PTO_MAX_MS / 4u;
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    TEST_ASSERT_FALSE(take_out_for("10.8.8.8", 55555, &dg));

    cid_client_acks(first, "10.8.8.8", 55555);
    out_reset();
    cid_client_asks("10.8.8.8", 55555);
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg)); // the peer did not move
}

// RFC 9146 sec 6: a record that does not open changes nothing, and a record that is not newer changes nothing.
static void test_rfc9146_s6_an_old_or_false_record_tests_no_address(void)
{
    OutDg dg;
    embed_u8 early[128];
    cid_client_up("10.0.0.5", 40001);
    const embed_word n =
        client_get_temp(&g_client.write, g_client.seq++, early, EMBED_SIZEOF(early), g_client.cid, g_client.cid_len);
    cid_client_asks("10.0.0.5", 40001);
    out_reset();
    TEST_ASSERT_TRUE(ingest_dgram(early, n, "10.9.9.9", 55555)); // it comes late, and its answer goes to the peer
    pump();
    TEST_ASSERT_FALSE(take_out_for("10.9.9.9", 55555, &dg));
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    early[n - 1u] ^= 1u;
    TEST_ASSERT_TRUE(ingest_dgram(early, n, "10.9.9.9", 55555));
    pump();
    TEST_ASSERT_FALSE(take_out_for("10.9.9.9", 55555, &dg));
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
}

static void ingest_bad_client_hello(const char *ip, embed_u16 port)
{
    embed_u8 garbage[8] = {0};
    embed_u8 frag[64];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, 0x01, 0, (embed_u32)EMBED_SIZEOF(garbage), 0, garbage,
                                 (embed_u32)EMBED_SIZEOF(garbage), frag, EMBED_SIZEOF(frag));
    embed_word fl = dtls_handshake_n;
    embed_u8 rec[128];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, frag, fl,
                                                          rec, EMBED_SIZEOF(rec));
    embed_word rl = dtls_record_n;
    ingest_dgram(rec, rl, ip, port);
}

static void ingest_noop(const char *ip, embed_u16 port)
{
    embed_u8 junk[1] = {0x16};
    ingest_dgram(junk, EMBED_SIZEOF(junk), ip, port);
}

static void test_begin_rejects_invalid_cfg(void)
{
    CoapsServerV.bind.port = PROTOCORE_COAPS_PORT;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&CoapsServerV.identity), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(CoapsServerV.identity)));
    CoapsServer.begin(protocore_coaps_server_span());
    TEST_ASSERT_FALSE(CoapsServerV.ok);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&CoapsServerV.identity), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(CoapsServerV.identity)));
    CoapsServerV.identity.cert_der = g_server_cert;
    CoapsServerV.identity.cert_len = 32;
    CoapsServerV.identity.rng = EMBED_NULL;
    CoapsServer.begin(protocore_coaps_server_span());
    TEST_ASSERT_FALSE(CoapsServerV.ok);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&CoapsServerV.identity), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(CoapsServerV.identity)));
    CoapsServerV.identity.rng = test_rng;
    CoapsServerV.identity.cert_der = EMBED_NULL;
    CoapsServerV.identity.cert_len = 32;
    CoapsServer.begin(protocore_coaps_server_span());
    TEST_ASSERT_FALSE(CoapsServerV.ok);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&CoapsServerV.identity), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(CoapsServerV.identity)));
    CoapsServerV.identity.rng = test_rng;
    CoapsServerV.identity.cert_der = g_server_cert;
    CoapsServerV.identity.cert_len = 0;
    CoapsServer.begin(protocore_coaps_server_span());
    TEST_ASSERT_FALSE(CoapsServerV.ok);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&CoapsServerV.identity), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(CoapsServerV.identity)));
    CoapsServerV.identity.cert_der = g_server_cert;
    CoapsServerV.identity.cert_len = 32;
    CoapsServerV.identity.rng = test_rng;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (CoapsServerV.identity.ed25519_seed), .src = (SERVER_ED_SEED),
               .bytes = (32));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (CoapsServerV.identity.cookie_key), .src = (SERVER_COOKIE_KEY),
               .bytes = (32));
    CoapsServerV.bind.port = 0;
    CoapsServer.begin(protocore_coaps_server_span());
    TEST_ASSERT_TRUE(CoapsServerV.ok);
}

static void test_poll_when_stopped(void)
{
    CoapsServer.stop(protocore_coaps_server_span());
    pump();
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, CoapsServerV.u8);
}

#if PROTOCORE_HAS_NET_STACK

// The server refuses an empty datagram. Thus no connection opens, and the peer gets no answer. A datagram that is too
// long cannot come here, because the UDP server drops it. The other arm has that case.
static void test_a_zero_length_datagram_is_dropped(void)
{
    embed_u8 d[8] = {0};
    ingest_dgram(d, 0, "10.0.0.5", 1);
    pump();

    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, CoapsServerV.u8);
    OutDg dg;
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 1, &dg));
}

#else

// The refusals ring_push makes, read off the return the injection seam reports. Only this arm has
// that return: with a network stack the datagram arrives through udp_ingest_cb, which discards it.
static void test_ingest_rejects_bad_len(void)
{
    embed_u8 d[8] = {0};
    TEST_ASSERT_FALSE(ingest_dgram(d, 0, "10.0.0.5", 1));
    static embed_u8 big[2000];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(big)));
    TEST_ASSERT_FALSE(ingest_dgram(big, EMBED_SIZEOF(big), "10.0.0.5", 1));
}

// Each entry of the ring holds a datagram, and a full ring refuses the next one. Three polls take the cursors past
// their two turns.
static void test_ingest_ring_full(void)
{
    embed_u8 d[8] = {0x16, 0, 0, 0, 0, 0, 0, 0};
    for (int turn = 0; turn < 3; turn++)
    {
        int pushed = 0;
        for (int i = 0; i < PROTOCORE_COAPS_INGEST_RING + 3; i++)
        {
            ingest_dgram(d, EMBED_SIZEOF(d), "10.0.0.5", 1);
            if (CoapsServerV.ok)
            {
                pushed++;
            }
        }
        TEST_ASSERT_EQUAL_INT(PROTOCORE_COAPS_INGEST_RING, pushed);
        pump();
    }
}

// The first borrow that begins takes the ring. A second borrow gets a refusal, and it takes no datagram.
static void test_one_borrow_has_the_ring(void)
{
    static EMBED_ALIGN(16) embed_u8 second[PROTOCORE_COAPS_SERVER_BORROW];
    static const embed_u8 DATAGRAM[8] = {0x16, 0, 0, 0, 0, 0, 0, 0};
    CoapsServer.begin(second);
    TEST_ASSERT_FALSE(CoapsServerV.ok);
    CoapsServerV.dgram.data = DATAGRAM;
    CoapsServerV.dgram.len = EMBED_SIZEOF(DATAGRAM);
    CoapsServerV.dgram.ip = "10.0.0.5";
    CoapsServerV.dgram.port = 1u;
    CoapsServer.ingest(second);
    TEST_ASSERT_FALSE(CoapsServerV.ok);
    TEST_ASSERT_TRUE(ingest_dgram(DATAGRAM, EMBED_SIZEOF(DATAGRAM), "10.0.0.5", 1u));
}

// A datagram with no address gets a refusal. The ring takes a text that is no address, and the poll gives it no
// connection.
static void test_ingest_addr_copy_edges(void)
{
    embed_u8 d[8] = {0x16, 0, 0, 0, 0, 0, 0, 0};
    TEST_ASSERT_FALSE(ingest_dgram(d, EMBED_SIZEOF(d), EMBED_NULL, 1));
    TEST_ASSERT_TRUE(ingest_dgram(d, EMBED_SIZEOF(d), "111.111.111.111.111.111", 2));
}

// RFC 9147 sec 5.1: the cookie proves the address of the client. It names an IPv6 address as it does an IPv4 one, and
// the same cookie from another address has no value.
static void test_a_cookie_names_the_address_of_its_client(void)
{
    static const char *const CLIENTS[2] = {"2001:db8::5", "10.0.0.5"};
    static const embed_u8 ADDRESSES[2][18] = {
        {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0x9C, 0x41},
        {10, 0, 0, 5, 0x9C, 0x41},
    };
    static const embed_word LENGTHS[2] = {18u, 6u};
    for (embed_word k = 0u; k < 2u; k++)
    {
        OutDg dg;
        embed_u8 hello[1024];
        embed_u8 other[18];
        embed_u8 payload[33];
        embed_word payload_len = 0u;
        embed_word len = 0u;
        out_reset();
        embed_u8 client_pub[32];
        embed_u8 ch[256];
        x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
        const embed_word ch_len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
        send_hello(CLIENTS[k], 40001u, ch, ch_len, 0u);
        pump();
        TEST_ASSERT_TRUE(take_out_for(CLIENTS[k], 40001u, &dg));
        const embed_word hello_len = frag_to_tls(dg.buf + 13u, dg.len - 13u, hello);
        TEST_ASSERT_TRUE(hello_len > 0u);
        const embed_u8 *const cookie = sh_extension(hello, hello_len, 0x002Cu, &len);
        TEST_ASSERT_NOT_NULL(cookie);
        TEST_ASSERT_TRUE(DtlsHandshake.cookie_verify(dtls_handshake_work, tw, SERVER_COOKIE_KEY, Clock.ms, 1000u,
                                                     ADDRESSES[k], LENGTHS[k], cookie + 2u, len - 2u, payload,
                                                     EMBED_SIZEOF(payload), &payload_len));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = other, .src = ADDRESSES[k], .bytes = LENGTHS[k]);
        other[LENGTHS[k] - 3u] ^= 1u; // the last octet of the address
        TEST_ASSERT_FALSE(DtlsHandshake.cookie_verify(dtls_handshake_work, tw, SERVER_COOKIE_KEY, Clock.ms, 1000u,
                                                      other, LENGTHS[k], cookie + 2u, len - 2u, payload,
                                                      EMBED_SIZEOF(payload), &payload_len));
    }
}

// With no sink, the answers of the server go nowhere, and the server runs on.
static void test_a_server_with_no_sink(void)
{
    static const embed_u8 RECORD[1] = {0x16};
    TEST_ASSERT_FALSE(ingest_dgram(EMBED_NULL, EMBED_SIZEOF(RECORD), "10.0.0.5", 1u));
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    len = hello_with_cookie("10.0.0.5", 40001u, ch, len, tw_tr);
    CoapsServerV.sink.fn = EMBED_NULL;
    CoapsServer.set_out_sink(protocore_coaps_server_span());
    send_hello("10.0.0.5", 40001u, ch, len, 1u);
    pump();
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);
    OutDg dg;
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001u, &dg));
}

static void test_malformed_peer_addr(void)
{
    const char *bad[] = {
        "999.0.0.1", "10..0.1", "10.0.x.1", "1.2.3", "0001.0.0.1",
    };
    for (unsigned i = 0; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        ingest_bad_client_hello(bad[i], (embed_u16)(50000 + i));
        pump();
        CoapsServer.active_conns(protocore_coaps_server_span());
        TEST_ASSERT_EQUAL_UINT8(0, CoapsServerV.u8);
    }
}

#endif

static void test_fatal_handshake_frees_slot(void)
{
    ingest_bad_client_hello("10.0.0.5", 40001);
    pump();
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, CoapsServerV.u8);
    OutDg dg;
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg)); // a fatal decode_error, in the clear
    TEST_ASSERT_EQUAL_size_t(15u, dg.len);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, dg.buf[0]);
    TEST_ASSERT_EQUAL_UINT8(2u, dg.buf[13]);
    TEST_ASSERT_EQUAL_UINT8(50u, dg.buf[14]);
}

// A client that closes gets the close_notify of the server (RFC 8446 sec 6.1), and its entry is free at once. A fatal
// alert gets no answer, and its entry is free also.
static void test_a_client_that_closes_frees_its_slot(void)
{
    static const embed_u8 ALERTS[2][2] = {{1u, 0u}, {2u, 80u}};
    for (embed_word i = 0u; i < 2u; i++)
    {
        DtlsRecordKeys w, r;
        client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
        embed_u8 rec[64];
        const embed_word n = DtlsRecord.protect(dtls_record_work, &w, 0, PROTOCORE_DTLS_CT_ALERT, ALERTS[i], 2u, rec,
                                                EMBED_SIZEOF(rec), EMBED_NULL, 0);
        TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
        pump();
        OutDg dg;
        TEST_ASSERT_EQUAL(i == 0u, take_out_for("10.0.0.5", 40001, &dg));
        CoapsServer.active_conns(protocore_coaps_server_span());
        TEST_ASSERT_EQUAL_UINT8(0, CoapsServerV.u8);
    }
}

static void test_pool_full_rejects_new_peer(void)
{
    for (embed_u8 i = 0; i < PROTOCORE_COAPS_MAX_CONNS; i++)
    {
        char ip[16] = "10.0.1.0";
        ip[7] = (char)('1' + i);
        ingest_real_client_hello(ip, (embed_u16)(1000 + i));
        pump();
    }
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_COAPS_MAX_CONNS, CoapsServerV.u8);

    out_reset();
    ingest_real_client_hello("10.0.1.9", 1099);
    pump();
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_COAPS_MAX_CONNS, CoapsServerV.u8);
    OutDg dg;
    TEST_ASSERT_FALSE(take_out_for("10.0.1.9", 1099, &dg));
}

static void test_a_silent_client_frees_its_slot(void)
{
    ingest_real_client_hello("10.0.0.7", 40003);
    pump();
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);

    // A client that sends no good record does not hold its entry. The copies go out until the idle time ends.
    embed_word copies = 0u;
    const embed_u32 begin = g_ms;
    OutDg dg;
    out_reset();
    while (g_conns() == 1u)
    {
        g_ms += 1000u;
        ingest_noop("10.0.0.7", 40003);
        pump();
        copies += take_out_for("10.0.0.7", 40003, &dg) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_COAPS_IDLE_MS, g_ms - begin);
    TEST_ASSERT_EQUAL_size_t(5u, copies); // after 1, 3, 7, 15 and 31 seconds
}

static void test_unknown_cid_dropped(void)
{
    const embed_u8 client_cid[3] = {0xC1, 0xC2, 0xC3};
    embed_u8 scid[PROTOCORE_DTLS_CID_MAX];
    embed_word scid_len = 0;
    DtlsRecordKeys w, r;
    client_handshake("10.0.0.5", 40001, &w, &r, client_cid, EMBED_SIZEOF(client_cid), scid, &scid_len);
    TEST_ASSERT_TRUE(scid_len > 0);
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);

    embed_u8 unknown[PROTOCORE_DTLS_CID_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (unknown), .src = (scid), .bytes = (scid_len));
    unknown[0] = (embed_u8)(unknown[0] ^ 0xFF);
    embed_u8 rec[128];
    embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), unknown, scid_len);
    TEST_ASSERT_TRUE(n > 0);

    out_reset();
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.9.9.9", 55555));
    pump();
    OutDg dg;
    TEST_ASSERT_FALSE(take_out_for("10.9.9.9", 55555, &dg));
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);
}

#if PROTOCORE_HAS_NET_STACK
// When the stack refuses a send, the connection stays. For the peer, that is the same as a lost datagram.
static void test_a_refused_send_keeps_the_slot(void)
{
    // The link is down, and the stack refuses the send.
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    len = hello_with_cookie("10.0.0.5", 40001, ch, len, tw_tr);
    host_peer_link_set(EMBED_FALSE);
    send_hello("10.0.0.5", 40001, ch, len, 1u);
    pump();
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);
    OutDg dg;
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
    host_peer_link_set(EMBED_TRUE);
}
#endif

static void test_slot_lookup_same_port_different_ip(void)
{
    DtlsRecordKeys wA, rA, wB, rB;
    client_handshake("10.0.2.5", 41000, &wA, &rA, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    client_handshake("10.0.2.6", 41000, &wB, &rB, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(2, CoapsServerV.u8);

    embed_u8 recA[128], recB[128];
    embed_word nA = client_get_temp(&wA, 0, recA, EMBED_SIZEOF(recA), EMBED_NULL, 0);
    embed_word nB = client_get_temp(&wB, 0, recB, EMBED_SIZEOF(recB), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(recA, nA, "10.0.2.5", 41000));
    TEST_ASSERT_TRUE(ingest_dgram(recB, nB, "10.0.2.6", 41000));
    pump();

    OutDg dgA, dgB;
    TEST_ASSERT_TRUE(take_out_for("10.0.2.5", 41000, &dgA));
    TEST_ASSERT_TRUE(take_out_for("10.0.2.6", 41000, &dgB));
    assert_coap_205(&rA, &dgA, EMBED_NULL, 0);
    assert_coap_205(&rB, &dgB, EMBED_NULL, 0);
}

static void test_slot_by_cid_skips_and_bounds(void)
{

    DtlsRecordKeys wPlain, rPlain;
    client_handshake("10.0.3.1", 42001, &wPlain, &rPlain, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);

    const embed_u8 client_cid[3] = {0xA1, 0xA2, 0xA3};
    embed_u8 scid[PROTOCORE_DTLS_CID_MAX];
    embed_word scid_len = 0;
    DtlsRecordKeys w, r;
    client_handshake("10.0.3.2", 42002, &w, &r, client_cid, EMBED_SIZEOF(client_cid), scid, &scid_len);
    TEST_ASSERT_TRUE(scid_len > 0);
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(2, CoapsServerV.u8);

    embed_u8 rec[128];
    embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), scid, scid_len);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.3.2", 42002));
    pump();
    OutDg dg;
    TEST_ASSERT_TRUE(take_out_for("10.0.3.2", 42002, &dg));
    assert_coap_205(&r, &dg, client_cid, EMBED_SIZEOF(client_cid));

    embed_u8 tiny[1] = {0x30};
    out_reset();
    TEST_ASSERT_TRUE(ingest_dgram(tiny, EMBED_SIZEOF(tiny), "10.9.9.8", 60000));
    pump();
    OutDg none;
    TEST_ASSERT_FALSE(take_out_for("10.9.9.8", 60000, &none));
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(2, CoapsServerV.u8);
}

static void test_cid_no_migration_when_address_unchanged(void)
{
    const embed_u8 client_cid[3] = {0xB1, 0xB2, 0xB3};
    embed_u8 scid[PROTOCORE_DTLS_CID_MAX];
    embed_word scid_len = 0;
    DtlsRecordKeys w, r;
    client_handshake("10.0.4.1", 43001, &w, &r, client_cid, EMBED_SIZEOF(client_cid), scid, &scid_len);
    TEST_ASSERT_TRUE(scid_len > 0);

    embed_u8 rec1[128];
    embed_word n1 = client_get_temp(&w, 0, rec1, EMBED_SIZEOF(rec1), scid, scid_len);
    TEST_ASSERT_TRUE(ingest_dgram(rec1, n1, "10.0.4.1", 43001));
    pump();
    OutDg dg1;
    TEST_ASSERT_TRUE(take_out_for("10.0.4.1", 43001, &dg1));
    assert_coap_205(&r, &dg1, client_cid, EMBED_SIZEOF(client_cid));
    CoapsServer.active_conns(protocore_coaps_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, CoapsServerV.u8);
}

// RFC 9147 sec 5.11: a client that starts again from the same address "SHOULD proceed with a new handshake", and the
// server "MUST NOT destroy the existing association until the client has demonstrated reachability".
static void test_rfc9147_s5_11_a_client_that_starts_again(void)
{
    DtlsRecordKeys w, r, w2, r2;
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    embed_u8 rec[128];
    OutDg dg;
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);

    // A false ClientHello gets a HelloRetryRequest. The association answers after it.
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    g_ms += 1000u;
    embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    len = hello_with_cookie("10.0.0.5", 40001, ch, len, tw_tr);
    embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    assert_coap_205(&r, &dg, EMBED_NULL, 0);

    // The client starts again. Its new keys work, and the old ones do not.
    g_ms += 1000u;
    client_handshake("10.0.0.5", 40001, &w2, &r2, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
    n = client_get_temp(&w2, 0, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    assert_coap_205(&r2, &dg, EMBED_NULL, 0);

    // The second ClientHello with the older cookie is a replay. The association stays.
    send_hello("10.0.0.5", 40001, ch, len, 1u);
    pump();
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
    n = client_get_temp(&w2, 1, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
}

// One fragment of the ClientHello in @p ch, from @p from on, with @p count octets.
static void send_fragment(const char *ip, embed_u16 port, const embed_u8 *ch, embed_word len, embed_u16 msg_seq,
                          embed_u32 from, embed_u32 count)
{
    embed_u8 frag[300];
    embed_u8 rec[320];
    const embed_word whole = DtlsHandshake.frag_build(dtls_handshake_work, ch[0], msg_seq, (embed_u32)(len - 4u), from,
                                                      ch + 4u + from, count, frag, EMBED_SIZEOF(frag));
    const embed_word sent = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, from + 1u,
                                                       frag, whole, rec, EMBED_SIZEOF(rec));
    TEST_ASSERT_TRUE(ingest_dgram(rec, sent, ip, port));
}

// A ClientHello in fragments needs an entry, because the server must put it together. The entry gives a
// HelloRetryRequest, and then it takes the second ClientHello. A client with a whole ClientHello takes the place of
// such an entry when the pool is full. An association stays until the cookie of the fragments is good.
static void test_a_client_hello_in_fragments(void)
{
    DtlsRecordKeys w, r;
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    embed_u8 hello[512];
    embed_u8 rec[128];
    embed_word value = 0u;
    OutDg dg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    g_ms += 1000u;
    const embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    const embed_u32 body = (embed_u32)(len - 4u); // explicit cast: the message has fewer than 256 octets
    send_fragment("10.0.0.5", 40001, ch, len, 0u, 60u, body - 60u);
    pump();
    TEST_ASSERT_EQUAL_UINT8(2, g_conns());
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
    send_fragment("10.0.0.5", 40001, ch, len, 0u, 0u, 60u);
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    const embed_word hrr_len = frag_to_tls(dg.buf + 13u, dg.len - 13u, hello);
    const embed_u8 *const cookie = sh_extension(hello, hrr_len, 0x002Cu, &value);
    TEST_ASSERT_NOT_NULL(cookie);
    embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001)); // the association is still up
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    assert_coap_205(&r, &dg, EMBED_NULL, 0);

    Buf b = {ch, len};
    b16(&b, 0x002c);
    b16(&b, (embed_u16)value); // explicit casts: the lengths are those of a message in one datagram
    bmem(&b, cookie, value);
    Buf extensions = {ch, 46};
    b16(&extensions, (embed_u16)(b.n - 48u));
    Buf whole = {ch, 2};
    b16(&whole, (embed_u16)(b.n - 4u));
    send_fragment("10.0.0.5", 40001, ch, b.n, 1u, 0u, 100u);
    send_fragment("10.0.0.5", 40001, ch, b.n, 1u, 100u, (embed_u32)(b.n - 104u));
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg)); // the flight of the server
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());                  // the new handshake took the place of the association
    n = client_get_temp(&w, 1, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
    pump();
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
}

// A connection that fails in its handshake sends its alert, and its entry is free.
static void test_a_bad_hello_in_fragments_gets_its_alert(void)
{
    static const embed_u8 BAD[14] = {TLS_HS_CLIENT_HELLO, 0u, 0u, 10u};
    OutDg dg;
    send_fragment("10.0.0.5", 40001, BAD, EMBED_SIZEOF(BAD), 0u, 0u, 5u);
    pump();
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
    send_fragment("10.0.0.5", 40001, BAD, EMBED_SIZEOF(BAD), 0u, 5u, 5u);
    pump();
    TEST_ASSERT_EQUAL_UINT8(0, g_conns());
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    TEST_ASSERT_EQUAL_size_t(15u, dg.len);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, dg.buf[0]);
    TEST_ASSERT_EQUAL_UINT8(50u, dg.buf[14]); // decode_error
}

// RFC 9147 sec 5.8.1: the second ClientHello arrives two times. The connection of the first copy sends its flight
// again, and no new one starts.
static void test_a_second_copy_of_the_hello(void)
{
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    OutDg first;
    OutDg second;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    len = hello_with_cookie("10.0.0.5", 40001, ch, len, tw_tr);
    send_hello("10.0.0.5", 40001, ch, len, 1u);
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &first));
    send_hello("10.0.0.5", 40001, ch, len, 1u);
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &second));
    TEST_ASSERT_EQUAL_size_t(first.len, second.len);
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
}

// A client sends one fragment, and then a whole ClientHello with its cookie. The entry of the fragment takes it.
static void test_a_whole_hello_after_a_fragment(void)
{
    DtlsRecordKeys w, r;
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    const embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    send_fragment("10.0.0.5", 40001, ch, len, 0u, 0u, 60u);
    pump();
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
}

// A replay in fragments: the cookie is good, and it is older than the one of the association. The association stays.
static void test_a_replay_in_fragments(void)
{
    DtlsRecordKeys w, r;
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    embed_u8 rec[128];
    OutDg dg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    len = hello_with_cookie("10.0.0.5", 40001, ch, len, tw_tr);
    g_ms += 1000u;
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    send_fragment("10.0.0.5", 40001, ch, len, 1u, 0u, 100u);
    pump();
    TEST_ASSERT_EQUAL_UINT8(2, g_conns());
    send_fragment("10.0.0.5", 40001, ch, len, 1u, 100u, (embed_u32)(len - 104u)); // explicit cast: below 256
    pump();
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
    const embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
    pump();
    TEST_ASSERT_TRUE(take_out_for("10.0.0.5", 40001, &dg));
    assert_coap_205(&r, &dg, EMBED_NULL, 0);
}

static void h_stop(const CoapRequest *req, CoapResponse *resp)
{
    h_temp(req, resp);
    CoapsServer.stop(protocore_coaps_server_span());
}

// The handler of a resource stops the server. The answer has no connection to go to, and the poll ends in order.
static void test_a_handler_that_stops_the_server(void)
{
    DtlsRecordKeys w, r;
    embed_u8 rec[128];
    OutDg dg;
    Coap.reset(protocore_coap_span());
    CoapV.resource.path = "/temp";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_stop;
    Coap.add_resource(protocore_coap_span());
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    const embed_word n = client_get_temp(&w, 0, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    TEST_ASSERT_TRUE(ingest_dgram(rec, n, "10.0.0.5", 40001));
    pump();
    TEST_ASSERT_FALSE(take_out_for("10.0.0.5", 40001, &dg));
    TEST_ASSERT_EQUAL_UINT8(0, g_conns());
}

// A client asks from a second address and never acknowledges the message that goes there. The copies have an end, the
// peer does not move, and the connection ends after PROTOCORE_DTLS_GIVE_UP_MS, although its requests are good.
static void test_a_client_that_acknowledges_nothing(void)
{
    OutDg dg;
    embed_word tests = 0u;
    cid_client_up("10.0.0.5", 40001);
    for (embed_word turn = 0u; turn < PROTOCORE_DTLS_MAX_RETRANSMITS + 5u; turn++)
    {
        out_reset();
        cid_client_asks("10.9.9.9", 55555);
        tests += take_out_for("10.9.9.9", 55555, &dg) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_DTLS_MAX_RETRANSMITS + 1u, tests);
    TEST_ASSERT_EQUAL_UINT8(1, g_conns());
    g_ms += PROTOCORE_DTLS_PTO_MAX_MS / 2u;
    out_reset();
    pump();
    TEST_ASSERT_EQUAL_UINT8(0, g_conns());
}

// Fragments from false addresses take no entry away from a client with a cookie.
static void test_fragments_do_not_fill_the_pool(void)
{
    DtlsRecordKeys w, r;
    embed_u8 client_pub[32];
    embed_u8 ch[256];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    const embed_word len = build_client_hello(ch, client_pub, EMBED_NULL, 0);
    for (embed_u16 peer = 0u; peer < PROTOCORE_COAPS_MAX_CONNS + 2u; peer++)
    {
        g_ms += 10u; // the oldest entry goes first
        send_fragment("10.66.0.1", (embed_u16)(2000u + peer), ch, len, 0u, 0u, 60u);
        pump();
    }
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_COAPS_MAX_CONNS, g_conns());
    client_handshake("10.0.0.5", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    client_handshake("10.0.0.6", 40001, &w, &r, EMBED_NULL, 0, EMBED_NULL, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_COAPS_MAX_CONNS, g_conns());
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_server_single_peer);
    RUN_TEST(test_a_full_pool_keeps_the_datagram);
    RUN_TEST(test_two_peers_routing);
    RUN_TEST(test_idle_reap);
    RUN_TEST(test_pto_retransmit_driven_by_poll);
    RUN_TEST(test_rfc9147_s11_a_new_address_needs_a_test);
    RUN_TEST(test_a_test_is_for_one_address);
    RUN_TEST(test_rfc9146_s6_an_old_or_false_record_tests_no_address);
    RUN_TEST(test_begin_rejects_invalid_cfg);
    RUN_TEST(test_poll_when_stopped);
#if PROTOCORE_HAS_NET_STACK
    RUN_TEST(test_a_zero_length_datagram_is_dropped);
#else
    RUN_TEST(test_ingest_rejects_bad_len);
    RUN_TEST(test_ingest_ring_full);
    RUN_TEST(test_one_borrow_has_the_ring);
    RUN_TEST(test_ingest_addr_copy_edges);
    RUN_TEST(test_malformed_peer_addr);
    RUN_TEST(test_a_cookie_names_the_address_of_its_client);
    RUN_TEST(test_a_server_with_no_sink);
#endif
    RUN_TEST(test_fatal_handshake_frees_slot);
    RUN_TEST(test_a_client_that_closes_frees_its_slot);
    RUN_TEST(test_pool_full_rejects_new_peer);
    RUN_TEST(test_a_silent_client_frees_its_slot);
    RUN_TEST(test_unknown_cid_dropped);
#if PROTOCORE_HAS_NET_STACK
    RUN_TEST(test_a_refused_send_keeps_the_slot);
#endif
    RUN_TEST(test_slot_lookup_same_port_different_ip);
    RUN_TEST(test_slot_by_cid_skips_and_bounds);
    RUN_TEST(test_cid_no_migration_when_address_unchanged);
    RUN_TEST(test_rfc9147_s5_11_a_client_that_starts_again);
    RUN_TEST(test_a_client_hello_in_fragments);
    RUN_TEST(test_a_bad_hello_in_fragments_gets_its_alert);
    RUN_TEST(test_fragments_do_not_fill_the_pool);
    RUN_TEST(test_a_second_copy_of_the_hello);
    RUN_TEST(test_a_whole_hello_after_a_fragment);
    RUN_TEST(test_a_replay_in_fragments);
    RUN_TEST(test_a_handler_that_stops_the_server);
    RUN_TEST(test_a_client_that_acknowledges_nothing);
    return UNITY_END();
}
