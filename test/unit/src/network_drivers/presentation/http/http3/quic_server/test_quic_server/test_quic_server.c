// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/h3_conn/h3_conn.h"
#include "network_drivers/presentation/http/http3/h3_frame/h3_frame.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_server/quic_server.h"
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/transport/udp/server/server.h"
#include "network_drivers/transport/udp/udp.h"
#include "protocore_net_host.h"
#include "shared/octets/octets.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 qpack_work[16]; // the borrow an entry takes; Qpack never reads it

static embed_u8 quic_crypto_work[16]; // the borrow an entry takes; QuicCrypto never reads it

static embed_u8 quic_packet_work[16]; // the borrow an entry takes; QuicPacket never reads it

static embed_u8 quic_frame_work[16]; // the borrow an entry takes; QuicFrame never reads it

static embed_u8 quic_tp_work[16]; // the borrow an entry takes; QuicTp never reads it

static embed_u8 h3_frame_work[16]; // the borrow an entry takes; H3Frame never reads it

static embed_u8 quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

static embed_u8 tw[4096];
static embed_u8 tw_t[4096];

void setUp()
{
    protocore_net_host_reset();
}
void tearDown()
{
    // A case that fails stops before its own stop. Thus the server stops here, and the next case binds the port anew.
    QuicServer.stop(protocore_quic_server_span());
}

#define H3_PORT 443

static const embed_u8 CERT[48] = {0x30, 0x2e, 0x02, 0x01, 0x02};
static embed_u8 SERVER_PRIV[32], SERVER_SEED[32], SERVER_RANDOM[32], CLIENT_PRIV[32];
static const embed_u8 ODCID[8] = {0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8};
static const embed_u8 CLIENT_SCID[4] = {0xc1, 0xc2, 0xc3, 0xc4};
static const embed_u8 SERVER_SCID[8] = {0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58};

static int g_rng_call;
static void test_rng(embed_u8 *out, embed_word len)
{
    if (g_rng_call == 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (SERVER_PRIV), .bytes = (len));
    }
    else if (g_rng_call == 1)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (SERVER_RANDOM), .bytes = (len));
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (SERVER_SCID), .bytes = (len));
    }
    g_rng_call++;
}

static embed_u8 g_out[16][1500];
static embed_word g_out_len[16];
static int g_out_n;

static void harvest(void)
{
    g_out_n = 0;
    for (embed_word i = 0; i < protocore_net_host_udp_count() && g_out_n < 16; i++)
    {
        const protocore_net_host_dgram *d = protocore_net_host_udp_at(i);
        if (d->len <= EMBED_SIZEOF(g_out[0]))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_out[g_out_n]), .src = (d->data), .bytes = (d->len));
            g_out_len[g_out_n] = d->len;
            g_out_n++;
        }
    }
}

static void deliver(const embed_u8 *dg, embed_word len, const char *ip, embed_u16 port)
{
    TEST_ASSERT_TRUE(protocore_net_host_udp_deliver(H3_PORT, ip, port, (void *)dg, (embed_u16)len));
}

static void run(embed_u32 now_ms)
{
    UdpListener.poll(protocore_udp_listener_span());
    QuicServer.now_ms = now_ms;
    QuicServer.poll(protocore_quic_server_span());
    UdpListener.poll(protocore_udp_listener_span());
    harvest();
}

static void feed(const embed_u8 *dg, embed_word len, const char *ip, embed_u16 port, embed_u32 now_ms)
{
    protocore_net_host_udp_reset();
    deliver(dg, len, ip, port);
    run(now_ms);
}

static char g_method[16], g_path[64];
// Keep the value of the field when its name is @p want.
static void keep_field(char *dst, embed_word cap, const char *want, const char *name, embed_word nlen,
                       const char *value, embed_word vlen)
{
    const embed_word want_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = 32u);
    if (nlen == want_len && protocore_octets_eq(name, want, nlen))
    {
        TEST_ASSERT_LESS_THAN(cap, vlen);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = value, .bytes = vlen);
        dst[vlen] = '\0';
    }
}

static void app_field(void *, embed_u32, embed_u64, const char *name, embed_word nlen, const char *value,
                      embed_word vlen)
{
    keep_field(g_method, EMBED_SIZEOF(g_method), ":method", name, nlen, value, vlen);
    keep_field(g_path, EMBED_SIZEOF(g_path), ":path", name, nlen, value, vlen);
}
// Send a whole response in two steps: the head, then the body.
static embed_bool answer(embed_u8 *h3, embed_u64 stream_id, const char *head, const void *body, embed_word len)
{
    H3ConnV.respond_args.stream_id = stream_id;
    H3ConnV.respond_args.head = head;
    H3ConnV.respond_args.head_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = head, .cap = 512u);
    H3ConnV.respond_args.end = (embed_bool)(len == 0u);
    H3Conn.respond_head(h3);
    if (!H3ConnV.ok || len == 0u)
    {
        return H3ConnV.ok;
    }
    H3ConnV.respond_args.data = (const embed_u8 *)body;
    H3ConnV.respond_args.data_len = len;
    H3ConnV.respond_args.end = EMBED_TRUE;
    H3Conn.respond_data(h3);
    return H3ConnV.ok;
}

static void app_request(void *, embed_u32 conn_id, embed_u64 sid, const embed_u8 *, embed_word)
{
    (void)answer(protocore_quic_server_h3(conn_id), sid, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
                 "hello h3", 8u);
}

static void fill()
{
    for (int i = 0; i < 32; i++)
    {
        SERVER_PRIV[i] = (embed_u8)(0x40 + i);
        SERVER_SEED[i] = (embed_u8)(0x80 + i);
        SERVER_RANDOM[i] = (embed_u8)(0xA0 + i);
        CLIENT_PRIV[i] = (embed_u8)(0x01 + i);
    }
    g_method[0] = g_path[0] = '\0';
    g_rng_call = 0;
    g_out_n = 0;
}

static void config(QuicServerConfig *scfg, void (*rng)(embed_u8 *, embed_word))
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (scfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*scfg)));
    scfg->cert_der = CERT;
    scfg->cert_len = EMBED_SIZEOF(CERT);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (scfg->ed25519_seed), .src = (SERVER_SEED), .bytes = (32));
    scfg->rng = rng;
}

static void wr_pn(embed_u8 *o, embed_u64 pn, embed_u8 pn_len)
{
    for (embed_u8 i = 0; i < pn_len; i++)
    {
        o[i] = (embed_u8)(pn >> (8 * (pn_len - 1 - i)));
    }
}
// RFC 9000 sec 14.1: a client gives a datagram with an Initial packet 1200 octets, with PADDING frames in the packet. A
// case about small packets sets this.
static embed_bool g_small_initial;

static embed_word build_long(embed_u8 *out, embed_word cap, embed_u8 type, const embed_u8 *dcid, embed_u8 dcl,
                             const embed_u8 *scid, embed_u8 scl, embed_u64 pn, QuicPacketKeys *keys,
                             const embed_u8 *frames, embed_word frame_len)
{
    static embed_u8 padded[1174];
    if (type == QUIC_LP_INITIAL && !g_small_initial && frame_len < EMBED_SIZEOF(padded) && cap >= 1250u)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = padded, .val = 0u, .bytes = EMBED_SIZEOF(padded));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = padded, .src = frames, .bytes = frame_len);
        frames = padded;
        frame_len = EMBED_SIZEOF(padded);
    }
    embed_u8 quic_packet_u8 = QuicPacket.pn_length(quic_packet_work, pn, -1);
    embed_u8 pn_len = quic_packet_u8;
    embed_word quic_packet_n =
        QuicPacket.build_long_header(quic_packet_work, out, cap, type, QUIC_VERSION_1, dcid, dcl, scid, scl, pn_len);
    embed_word p = quic_packet_n;
    if (type == QUIC_LP_INITIAL)
    {
        embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, out + p, cap - p, 0);
        p += quic_varint_n;
    }
    embed_word quic_varint_n =
        QuicVarint.encode(quic_varint_work, out + p, cap - p, (embed_u64)pn_len + frame_len + 16);
    p += quic_varint_n;
    embed_word pn_off = p;
    wr_pn(out + p, pn, pn_len);
    p += pn_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (frames), .bytes = (frame_len));
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, out, cap, pn_off, pn_len, pn, frame_len, keys, EMBED_TRUE);
    return quic_crypto_n;
}
static embed_word build_short(embed_u8 *out, embed_word cap, const embed_u8 *dcid, embed_u8 dcl, embed_u64 pn,
                              QuicPacketKeys *keys, const embed_u8 *frames, embed_word frame_len)
{
    embed_u8 quic_packet_u8 = QuicPacket.pn_length(quic_packet_work, pn, -1);
    embed_u8 pn_len = quic_packet_u8;
    out[0] = (embed_u8)(0x40 | (pn_len - 1));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + 1), .src = (dcid), .bytes = (dcl));
    embed_word pn_off = 1 + dcl;
    wr_pn(out + pn_off, pn, pn_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + pn_off + pn_len), .src = (frames), .bytes = (frame_len));
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, out, cap, pn_off, pn_len, pn, frame_len, keys, EMBED_FALSE);
    return quic_crypto_n;
}
static embed_word open_long(const embed_u8 *dg, embed_word len, QuicPacketKeys *keys, embed_u8 *plain, embed_word *wire,
                            embed_u8 *type)
{
    QuicLongHeader h;
    embed_bool quic_packet_ok = QuicPacket.parse_long_header(quic_packet_work, dg, len, &h);
    TEST_ASSERT_TRUE(quic_packet_ok);
    *type = h.type;
    embed_word off = h.hdr_len;
    if (h.type == QUIC_LP_INITIAL)
    {
        embed_u64 tl = 0;
        embed_word c = 0;
        QuicVarint.decode(quic_varint_work, dg + off, len - off, &tl, &c);
        off += c + (embed_word)tl;
    }
    embed_u64 length = 0;
    embed_word c = 0;
    QuicVarint.decode(quic_varint_work, dg + off, len - off, &length, &c);
    off += c;
    *wire = off + (embed_word)length;
    static embed_u8 work[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (work), .src = (dg), .bytes = (*wire));
    embed_u64 pn = 0;
    embed_word quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, work, off, (embed_word)length, 0, keys, EMBED_TRUE, plain, &pn);
    return quic_crypto_n;
}
static embed_word open_short(const embed_u8 *dg, embed_word len, embed_u8 dcl, QuicPacketKeys *keys, embed_u8 *plain)
{
    static embed_u8 work[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (work), .src = (dg), .bytes = (len));
    embed_u64 pn = 0;
    embed_word quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, work, 1 + dcl, len - (1 + dcl), 0, keys, EMBED_FALSE, plain, &pn);
    return quic_crypto_n;
}
static embed_word extract_crypto(const embed_u8 *p, embed_word len, embed_u8 *out)
{
    embed_word off = 0, got = 0;
    while (off < len)
    {
        if (p[off] == QUIC_FT_PADDING)
        {
            off++;
            continue;
        }
        QuicFrameHeader f;
        embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, p + off, len - off, &f);
        embed_word n = quic_frame_n;
        if (!n)
        {
            break;
        }
        off += n;
        if (f.type == QUIC_FT_CRYPTO)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + got), .src = (f.crypto.data),
                       .bytes = ((embed_word)f.crypto.length));
            got += (embed_word)f.crypto.length;
        }
    }
    return got;
}
// Put the Source Connection ID of the client into its parameters, as RFC 9000 sec 7.3 tells.
static void own_scid(QuicTransportParams *tp, embed_u8 len)
{
    tp->has_initial_scid = EMBED_TRUE;
    tp->initial_scid_len = len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tp->initial_scid, .src = CLIENT_SCID, .bytes = len);
}

static embed_word build_client_hello(embed_u8 *out, const embed_u8 client_pub[32], const embed_u8 *tp,
                                     embed_word tp_len)
{
    embed_word p = 0;
    out[p++] = TLS_HS_CLIENT_HELLO;
    embed_word hs = p;
    p += 3;
    out[p++] = 0x03;
    out[p++] = 0x03;
    for (int i = 0; i < 32; i++)
    {
        out[p++] = (embed_u8)i;
    }
    out[p++] = 0x00;
    out[p++] = 0x00;
    out[p++] = 0x02;
    out[p++] = 0x13;
    out[p++] = 0x01;
    out[p++] = 0x01;
    out[p++] = 0x00;
    embed_word ext = p;
    p += 2;
    static const embed_u8 sv[] = {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04};
    static const embed_u8 sg[] = {0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d};
    static const embed_u8 sa[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07};
    static const embed_u8 ks[] = {0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20};
    static const embed_u8 al[] = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (sv), .bytes = (EMBED_SIZEOF(sv)));
    p += EMBED_SIZEOF(sv);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (sg), .bytes = (EMBED_SIZEOF(sg)));
    p += EMBED_SIZEOF(sg);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (sa), .bytes = (EMBED_SIZEOF(sa)));
    p += EMBED_SIZEOF(sa);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (ks), .bytes = (EMBED_SIZEOF(ks)));
    p += EMBED_SIZEOF(ks);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (client_pub), .bytes = (32));
    p += 32;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (al), .bytes = (EMBED_SIZEOF(al)));
    p += EMBED_SIZEOF(al);
    out[p++] = 0x00;
    out[p++] = 0x39;
    out[p++] = (embed_u8)(tp_len >> 8);
    out[p++] = (embed_u8)tp_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (tp), .bytes = (tp_len));
    p += tp_len;
    embed_u16 el = (embed_u16)(p - ext - 2);
    out[ext] = (embed_u8)(el >> 8);
    out[ext + 1] = (embed_u8)el;
    embed_u32 hl = (embed_u32)(p - hs - 3);
    out[hs] = (embed_u8)(hl >> 16);
    out[hs + 1] = (embed_u8)(hl >> 8);
    out[hs + 2] = (embed_u8)hl;
    return p;
}

static embed_word make_client_initial(embed_u8 *dg, embed_word cap)
{
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, EMBED_SIZEOF(CLIENT_SCID));
    ctp.initial_max_data = 524288;
    ctp.initial_max_sd_bidi_local = 131072;
    ctp.initial_max_sd_uni = 1024;
    embed_u8 ctpe[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctpe, EMBED_SIZEOF(ctpe));
    embed_word ctpl = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    embed_u8 ch[512];
    embed_word chl = build_client_hello(ch, client_pub, ctpe, ctpl);
    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, ch, chl);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
    return build_long(dg, cap, QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 0,
                      &init.client, frames, fl);
}

typedef struct
{
    char *s;
} StatusCapture;

static embed_bool capture_status(void *c, const char *nm, embed_word nl, const char *v, embed_word vl)
{
    if (nl == 7 && ((int)protocore_octets_eq(nm, ":status", 7)))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (((StatusCapture *)c)->s), .src = (v), .bytes = (vl));
        ((StatusCapture *)c)->s[vl] = 0;
    }
    return EMBED_TRUE;
}

static embed_bool response_ok(QuicPacketKeys *ap_s)
{
    embed_u8 plain[2048];
    for (int d = 0; d < g_out_n; d++)
    {
        const embed_u8 *dg = g_out[d];
        embed_word len = g_out_len[d];
        embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, dg[0]);
        if (quic_packet_ok)
        {
            continue;
        }
        embed_word p2 = open_short(dg, len, EMBED_SIZEOF(CLIENT_SCID), ap_s, plain);
        if (p2 == PROTOCORE_WORD_MAX)
        {
            continue;
        }
        embed_word fo = 0;
        while (fo < p2)
        {
            if (plain[fo] == QUIC_FT_PADDING)
            {
                fo++;
                continue;
            }
            QuicFrameHeader f;
            embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, plain + fo, p2 - fo, &f);
            embed_word n = quic_frame_n;
            if (!n)
            {
                break;
            }
            fo += n;
            if (!(f.type >= QUIC_FT_STREAM && f.type <= QUIC_FT_STREAM + 7 && f.stream.id == 0))
            {
                continue;
            }
            const embed_u8 *sp = f.stream.data;
            embed_word so = 0, sn = (embed_word)f.stream.length;
            char status[8] = {0};
            embed_bool data_ok = EMBED_FALSE;
            while (so < sn)
            {
                H3FrameHeader hf;
                embed_bool h3_frame_ok = H3Frame.parse_header(h3_frame_work, sp + so, sn - so, &hf);
                if (!h3_frame_ok)
                {
                    break;
                }
                const embed_u8 *hp = sp + so + hf.header_len;
                if (hf.type == H3_HEADERS)
                {
                    char sc[128];
                    StatusCapture e = {status};
                    embed_bool qpack_ok =
                        Qpack.decode(qpack_work, hp, (embed_word)hf.length, sc, EMBED_SIZEOF(sc), capture_status, &e);
                    (void)qpack_ok;
                }
                else if (hf.type == H3_DATA)
                {
                    if (hf.length == 8 && ((int)protocore_octets_eq(hp, "hello h3", 8)))
                    {
                        data_ok = EMBED_TRUE;
                    }
                }
                so += hf.header_len + (embed_word)hf.length;
            }
            if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (status), .other = ("200"), .cap = MMGR_CARCER_MAX,
                             .ci = EMBED_FALSE)) == 0 &&
                data_ok)
            {
                return EMBED_TRUE;
            }
        }
    }
    return EMBED_FALSE;
}

void test_quic_server_http3_get()
{
    fill();

    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, EMBED_SIZEOF(CLIENT_SCID));
    ctp.initial_max_data = 524288;
    ctp.initial_max_sd_bidi_local = 131072;
    ctp.initial_max_sd_uni = 1024;
    embed_u8 ctpe[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctpe, EMBED_SIZEOF(ctpe));
    embed_word ctpl = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    embed_u8 ch[512];
    embed_word chl = build_client_hello(ch, client_pub, ctpe, ctpl);
    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, ch, chl);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames, fl);

    feed(dg, dl, "192.0.2.10", 40000, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);
    TEST_ASSERT_GREATER_THAN(0, g_out_n);

    embed_u8 plain[2048], sh[512], hsf[1024];
    embed_word wire = 0;
    embed_u8 ty = 0;
    embed_word pt = open_long(g_out[0], g_out_len[0], &init.server, plain, &wire, &ty);
    embed_word shl = extract_crypto(plain, pt, sh);
    embed_u8 server_pub[32], ecdhe[32];
    x25519.public_key(tw, SERVER_PRIV, server_pub);
    (void)x25519.shared(tw, CLIENT_PRIV, server_pub, ecdhe);
    embed_u8 *t;
    embed_u8 chsh[32], chsf[32];
    t = tw_t;
    sha256.begin(t);
    sha256.take(t, ch, chl);
    sha256.take(t, sh, shl);
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = chsh, .at = sha256.finish(t),
                   .size = (embed_word)IDEMIP_SHA256_LEN);
    }
    Tls13KeySchedule cks;
    static embed_u8 ks_store_464[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_464;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = chsh;
    Tls13Ks.handshake(EMBED_NULL);
    QuicPacketKeys hs_s, hs_c, ap_s, ap_c;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_HS, &hs_s);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_HS, &hs_c);
    embed_word hw = 0;
    embed_u8 hty = 0;
    embed_word hpt = open_long(g_out[0] + wire, g_out_len[0] - wire, &hs_s, plain, &hw, &hty);
    embed_word hsfl = extract_crypto(plain, hpt, hsf);
    sha256.take(t, hsf, hsfl);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = chsf, .at = sha256.finish(t), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = chsf;
    Tls13Ks.master(EMBED_NULL);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_AP, &ap_s);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_AP, &ap_c);

    embed_u8 ifr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, ifr, EMBED_SIZEOF(ifr), 0, 0, 0);
    embed_word ifl = quic_frame_n;
    embed_u8 idg[256];
    embed_word idl = build_long(idg, EMBED_SIZEOF(idg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                EMBED_SIZEOF(CLIENT_SCID), 1, &init.client, ifr, ifl);
    embed_u8 cfin[36] = {TLS_HS_FINISHED, 0x00, 0x00, 0x20};
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.finished_args.base_secret = cks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = chsf;
    Tls13KsV.finished_args.out = cfin + 4;
    Tls13Ks.finished_mac(EMBED_NULL);
    embed_u8 hfr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, hfr, EMBED_SIZEOF(hfr), 0, 0, 0);
    embed_word hfl = quic_frame_n;
    quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, hfr + hfl, EMBED_SIZEOF(hfr) - hfl, 0, cfin, EMBED_SIZEOF(cfin));
    hfl += quic_frame_n;
    embed_word hdl = build_long(idg + idl, EMBED_SIZEOF(idg) - idl, QUIC_LP_HANDSHAKE, ODCID, EMBED_SIZEOF(ODCID),
                                CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 0, &hs_c, hfr, hfl);
    feed(idg, idl + hdl, "192.0.2.10", 40000, 0);

    embed_u8 block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "GET", 3);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/hello", 6);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":authority", 10, "h3.test", 7);
    bp += qpack_n;
    embed_u8 h3req[256];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, h3req, EMBED_SIZEOF(h3req), block, bp);
    embed_word h3l = h3_frame_n;
    embed_u8 sfr[300];
    quic_frame_n = QuicFrame.build_stream(quic_frame_work, sfr, EMBED_SIZEOF(sfr), 0, 0, h3req, h3l, EMBED_TRUE);
    embed_word sfrl = quic_frame_n;
    embed_u8 s1[512];
    embed_word s1l = build_short(s1, EMBED_SIZEOF(s1), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 0, &ap_c, sfr, sfrl);

    // RFC 9000 sec 9.3: the client has another port now, and its answer goes there.
    feed(s1, s1l, "192.0.2.10", 40007, 0);
    embed_u32 at_new_port = 0u;
    for (embed_word i = 0u; i < protocore_net_host_udp_count(); i++)
    {
        at_new_port += protocore_net_host_udp_at(i)->dst_port == 40007u ? 1u : 0u;
    }
    TEST_ASSERT_TRUE(at_new_port > 0u);

    TEST_ASSERT_EQUAL_STRING("GET", g_method);
    TEST_ASSERT_EQUAL_STRING("/hello", g_path);

    TEST_ASSERT_TRUE(response_ok(&ap_s));

    QuicServer.stop(protocore_quic_server_span());
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, QuicServer.u8);
}

void test_idle_connection_reaped()
{
    fill();
    embed_u32 now = 100000;

    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    embed_u8 dg[1500];
    embed_word dl = make_client_initial(dg, EMBED_SIZEOF(dg));
    feed(dg, dl, "192.0.2.10", 40000, now);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    now += PROTOCORE_QUIC_IDLE_MS - 1;
    run(now);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);
    now += 2;
    run(now);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, QuicServer.u8);

    QuicServer.stop(protocore_quic_server_span());
}

static void bulk_rng(embed_u8 *out, embed_word len)
{
    for (embed_word i = 0; i < len; i++)
    {
        out[i] = (embed_u8)(i * 7 + 1);
    }
}

static embed_word make_min_initial(embed_u8 *dg, embed_word cap, const embed_u8 *dcid, embed_u8 dcl)
{
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, dcid, dcl, &init);
    embed_u8 frames[64];
    const embed_word fl = QuicFrame.build_padding(quic_frame_work, frames, EMBED_SIZEOF(frames), 20);
    return build_long(dg, cap, QUIC_LP_INITIAL, dcid, dcl, CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 0, &init.client,
                      frames, fl);
}

void test_quic_server_input_guards()
{
    fill();

    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = EMBED_NULL;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_FALSE(QuicServer.ok);
    QuicServerConfig scfg;
    config(&scfg, EMBED_NULL);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_FALSE(QuicServer.ok);

    QuicServer.stop(protocore_quic_server_span());
    QuicServer.now_ms = 0;
    QuicServer.poll(protocore_quic_server_span());

    scfg.rng = test_rng;
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    embed_u8 one[1] = {0x40};
    feed(one, 0, "192.0.2.1", 1, 0);
    static embed_u8 huge[PROTOCORE_QUIC_MAX_DATAGRAM + 1];
    feed(huge, EMBED_SIZEOF(huge), "192.0.2.1", 1, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, QuicServer.u8);
    TEST_ASSERT_EQUAL_INT(0, (int)protocore_net_host_udp_sent());

    TEST_ASSERT_NULL(protocore_quic_server_h3(999999));
    TEST_ASSERT_FALSE(answer(EMBED_NULL, 0, "HTTP/1.1 200 OK\r\n\r\n", EMBED_NULL, 0u));

    embed_u8 bad_long[1] = {0xC0};
    feed(bad_long, EMBED_SIZEOF(bad_long), "192.0.2.1", 1, 0);
    embed_u8 short_tiny[2] = {0x40, 0x00};
    feed(short_tiny, EMBED_SIZEOF(short_tiny), "192.0.2.1", 1, 0);
    embed_u8 short_unknown[1 + PROTOCORE_QUIC_SCID_LEN] = {0x40, 9, 9, 9, 9, 9, 9, 9, 9};
    feed(short_unknown, EMBED_SIZEOF(short_unknown), "192.0.2.1", 1, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, QuicServer.u8);

    QuicServer.stop(protocore_quic_server_span());
}

void test_ingest_ring_drops_past_capacity()
{
    fill();
    QuicServerConfig scfg;
    config(&scfg, bulk_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    embed_u8 dcid_a[8] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7};
    embed_u8 dcid_b[8] = {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7};
    static embed_u8 a[1500], b[1500];
    embed_u8 junk[1] = {0x40};
    embed_word al = make_min_initial(a, EMBED_SIZEOF(a), dcid_a, EMBED_SIZEOF(dcid_a));
    embed_word bl = make_min_initial(b, EMBED_SIZEOF(b), dcid_b, EMBED_SIZEOF(dcid_b));

    deliver(a, al, "192.0.2.1", 1);
    for (int i = 0; i < PROTOCORE_QUIC_INGEST_RING - 2; i++)
    {
        deliver(junk, EMBED_SIZEOF(junk), "192.0.2.1", 1);
    }
    deliver(b, bl, "192.0.2.1", 1);
    run(0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(2, QuicServer.u8);

    QuicServer.stop(protocore_quic_server_span());
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    deliver(a, al, "192.0.2.1", 1);
    for (int i = 0; i < PROTOCORE_QUIC_INGEST_RING - 1; i++)
    {
        deliver(junk, EMBED_SIZEOF(junk), "192.0.2.1", 1);
    }
    deliver(b, bl, "192.0.2.1", 1);
    run(0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    QuicServer.stop(protocore_quic_server_span());
}

void test_quic_server_pool_full()
{
    fill();
    QuicServerConfig scfg;
    config(&scfg, bulk_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    for (int i = 0; i <= PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        embed_u8 dcid[8] = {0xA0, (embed_u8)i, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5};
        embed_u8 dg[1500];
        embed_word dl = make_min_initial(dg, EMBED_SIZEOF(dg), dcid, EMBED_SIZEOF(dcid));
        deliver(dg, dl, "192.0.2.10", 40000);
    }
    run(0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_QUIC_MAX_CONNS, QuicServer.u8);
    QuicServer.stop(protocore_quic_server_span());
}

void test_quic_server_replies_to_the_captured_peer()
{
    fill();
    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    embed_u8 dg[1500];
    embed_word dl = make_client_initial(dg, EMBED_SIZEOF(dg));
    // The longest text of a dotted quad, 15 characters, from a source that names one host. RFC 1122 sec 3.2.1.3
    // discards a datagram from a broadcast source. Thus 255.255.255.255 does not arrive.
    feed(dg, dl, "223.255.255.254", 40009, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    TEST_ASSERT_GREATER_THAN(0, (int)protocore_net_host_udp_count());
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_TYPE_V4, d->type);
    TEST_ASSERT_EQUAL_UINT8(223, d->addr[0]);
    TEST_ASSERT_EQUAL_UINT8(254, d->addr[3]);
    TEST_ASSERT_EQUAL_UINT16(40009, d->dst_port);
    TEST_ASSERT_EQUAL_UINT16(H3_PORT, d->src_port);

    QuicServer.stop(protocore_quic_server_span());
}

// An IPv6 client off the link, whose address text is 32 characters: past the 15 of the longest dotted quad. The
// server takes the connection and answers to that address over IPv6, through the router of the link.
void test_quic_server_answers_an_ipv6_peer()
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    fill();
    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    embed_u8 dg[1500];
    embed_word dl = make_client_initial(dg, EMBED_SIZEOF(dg));
    feed(dg, dl, "2001:db8:1:2:ffff:ffff:ffff:fffe", 40010, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    TEST_ASSERT_GREATER_THAN(0, (int)protocore_net_host_udp_count());
    const protocore_net_host_dgram *d = protocore_net_host_udp_at(0);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_TYPE_V6, d->type);
    static const embed_u8 client[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u,    0x01u, 0u,    0x02u,
                                        0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFEu};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(client, d->addr, 16);
    TEST_ASSERT_EQUAL_UINT16(40010, d->dst_port);
    TEST_ASSERT_EQUAL_UINT16(H3_PORT, d->src_port);

    QuicServer.stop(protocore_quic_server_span());
}

void test_quic_server_unknown_id_with_active_conn()
{
    fill();
    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    embed_u8 dg0[1500];
    embed_word dl0 = make_min_initial(dg0, EMBED_SIZEOF(dg0), ODCID, EMBED_SIZEOF(ODCID));
    feed(dg0, dl0, "192.0.2.10", 40000, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    TEST_ASSERT_NULL(protocore_quic_server_h3(2));

    QuicServer.stop(protocore_quic_server_span());
}

void test_quic_server_begin_default_port()
{
    fill();
    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = 0;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);
    TEST_ASSERT_TRUE(host_peer_udp_bound(PROTOCORE_HTTP3_PORT));
    QuicServer.stop(protocore_quic_server_span());
}

void test_quic_server_route_header_edges()
{
    fill();
    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    embed_u8 dg0[1500];
    embed_word dl0 = make_min_initial(dg0, EMBED_SIZEOF(dg0), ODCID, EMBED_SIZEOF(ODCID));
    feed(dg0, dl0, "192.0.2.10", 40000, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    embed_u8 short_dcid[4] = {0x11, 0x22, 0x33, 0x44};
    embed_u8 hs_hdr[64];
    embed_word quic_packet_n =
        QuicPacket.build_long_header(quic_packet_work, hs_hdr, EMBED_SIZEOF(hs_hdr), QUIC_LP_HANDSHAKE, QUIC_VERSION_1,
                                     short_dcid, EMBED_SIZEOF(short_dcid), CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 1);
    embed_word hs_len = quic_packet_n;
    deliver(hs_hdr, hs_len, "192.0.2.11", 40001);

    embed_u8 other_dcid[8] = {0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78};
    embed_u8 ver_hdr[64];
    quic_packet_n =
        QuicPacket.build_long_header(quic_packet_work, ver_hdr, EMBED_SIZEOF(ver_hdr), QUIC_LP_INITIAL, 0xAABBCCDDu,
                                     other_dcid, EMBED_SIZEOF(other_dcid), CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 1);
    embed_word ver_len = quic_packet_n;
    deliver(ver_hdr, ver_len, "192.0.2.12", 40002);

    embed_u8 scid_hdr[64];
    quic_packet_n = QuicPacket.build_long_header(quic_packet_work, scid_hdr, EMBED_SIZEOF(scid_hdr), QUIC_LP_HANDSHAKE,
                                                 QUIC_VERSION_1, SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), CLIENT_SCID,
                                                 EMBED_SIZEOF(CLIENT_SCID), 1);
    embed_word scid_hdr_len = quic_packet_n;
    deliver(scid_hdr, scid_hdr_len, "192.0.2.13", 40003);

    run(0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    embed_u8 wrong_scid[1 + PROTOCORE_QUIC_SCID_LEN];
    wrong_scid[0] = 0x40;
    for (int i = 0; i < PROTOCORE_QUIC_SCID_LEN; i++)
    {
        wrong_scid[1 + i] = (embed_u8)(0xEE + i);
    }
    feed(wrong_scid, EMBED_SIZEOF(wrong_scid), "192.0.2.14", 40004, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    QuicServer.stop(protocore_quic_server_span());
}

// Starts the server for one case.
static void server_begin(void (*rng)(embed_u8 *, embed_word))
{
    static QuicServerConfig scfg;
    fill();
    config(&scfg, rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);
}

// RFC 9000 sec 14.1: a datagram of less than 1200 octets opens no connection.
void test_s14_1_a_small_datagram_opens_no_connection()
{
    server_begin(test_rng);
    embed_u8 dg[1500] = {0u};
    g_small_initial = EMBED_TRUE;
    TEST_ASSERT_TRUE(make_min_initial(dg, EMBED_SIZEOF(dg), ODCID, EMBED_SIZEOF(ODCID)) < 200u);
    g_small_initial = EMBED_FALSE;
    feed(dg, 1199u, "192.0.2.10", 40000, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, QuicServer.u8);
    TEST_ASSERT_EQUAL_INT(0, (int)protocore_net_host_udp_sent());
    feed(dg, 1200u, "192.0.2.10", 40000, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);
    QuicServer.stop(protocore_quic_server_span());
}

// Sec 6.1: a client with another version learns which one this server has. A small datagram, a Version Negotiation
// packet and a Handshake packet get no answer.
void test_s6_1_another_version_gets_a_version_negotiation()
{
    server_begin(test_rng);
    embed_u8 dg[1200] = {0u};
    (void)QuicPacket.build_long_header(quic_packet_work, dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, 0x0A1A2A3Au, ODCID,
                                       EMBED_SIZEOF(ODCID), CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 1);
    feed(dg, 1199u, "192.0.2.10", 40000, 0);
    TEST_ASSERT_EQUAL_INT(0, (int)protocore_net_host_udp_sent());
    feed(dg, 1200u, "192.0.2.10", 40000, 0);
    TEST_ASSERT_EQUAL_INT(1, (int)protocore_net_host_udp_sent());
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, QuicServer.u8);
    // Sec 17.2.1: the version is 0, the two IDs change places, and the versions follow.
    QuicLongHeader answer_head;
    TEST_ASSERT_TRUE(g_out_len[0] > 4u);
    TEST_ASSERT_TRUE(QuicPacket.parse_long_header(quic_packet_work, g_out[0], g_out_len[0], &answer_head));
    TEST_ASSERT_EQUAL_HEX32(0u, answer_head.version);
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(CLIENT_SCID), answer_head.dcid_len);
    TEST_ASSERT_EQUAL_MEMORY(CLIENT_SCID, answer_head.dcid, EMBED_SIZEOF(CLIENT_SCID));
    TEST_ASSERT_EQUAL_MEMORY(ODCID, answer_head.scid, EMBED_SIZEOF(ODCID));
    static const embed_u8 ONE[4] = {0x00, 0x00, 0x00, 0x01};
    TEST_ASSERT_EQUAL_MEMORY(ONE, g_out[0] + g_out_len[0] - 4u, 4u);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = dg + 1, .val = 0u, .bytes = 4u); // sec 6.1: no answer to such a packet
    feed(dg, 1200u, "192.0.2.10", 40000, 0);
    TEST_ASSERT_EQUAL_INT(0, (int)protocore_net_host_udp_sent());
    QuicServer.stop(protocore_quic_server_span());
}

// RFC 9000 sec 17.2.1: another version has connection IDs of up to 255 octets, and it can use each bit of the first
// octet but the highest. The answer repeats the two IDs whole.
void test_s17_2_1_another_version_with_the_longest_ids()
{
    server_begin(test_rng);
    static embed_u8 dg[1200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dg, .val = 0u, .bytes = EMBED_SIZEOF(dg));
    static const embed_u8 HEAD[6] = {0x80, 0x0A, 0x1A, 0x2A, 0x3A, 255u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dg, .src = HEAD, .bytes = EMBED_SIZEOF(HEAD));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dg + 6, .val = 0xD1u, .bytes = 255u);
    dg[261] = 255u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = dg + 262, .val = 0xC2u, .bytes = 255u);
    feed(dg, EMBED_SIZEOF(dg), "192.0.2.10", 40000, 0);
    TEST_ASSERT_EQUAL_INT(1, (int)protocore_net_host_udp_sent());
    TEST_ASSERT_EQUAL_UINT(521u, g_out_len[0]);
    TEST_ASSERT_EQUAL_UINT8(255u, g_out[0][5]);
    TEST_ASSERT_EQUAL_MEMORY(dg + 262, g_out[0] + 6, 255u);
    TEST_ASSERT_EQUAL_UINT8(255u, g_out[0][261]);
    TEST_ASSERT_EQUAL_MEMORY(dg + 6, g_out[0] + 262, 255u);

    // A 1-RTT packet of no connection, and a packet of version 1 that opens none, get no such answer.
    dg[0] = 0x40u;
    feed(dg, EMBED_SIZEOF(dg), "192.0.2.10", 40000, 0);
    TEST_ASSERT_EQUAL_INT(0, (int)protocore_net_host_udp_sent());
    static const embed_u8 ONE[5] = {0xE0, 0u, 0u, 0u, 1u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dg, .src = ONE, .bytes = EMBED_SIZEOF(ONE));
    feed(dg, EMBED_SIZEOF(dg), "192.0.2.10", 40000, 0);
    TEST_ASSERT_EQUAL_INT(0, (int)protocore_net_host_udp_sent());
    QuicServer.stop(protocore_quic_server_span());
}

// A new client takes the entry of a connection that closed, when no other entry is free.
void test_a_closed_connection_gives_its_entry_to_a_new_client()
{
    server_begin(bulk_rng);
    embed_u8 dg[1500];
    embed_word dl = 0u;
    for (int i = 0; i < PROTOCORE_QUIC_MAX_CONNS; i++)
    {
        embed_u8 dcid[8] = {0xA0, (embed_u8)i, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5};
        dl = make_min_initial(dg, EMBED_SIZEOF(dg), dcid, EMBED_SIZEOF(dcid));
        deliver(dg, dl, "192.0.2.10", 40000);
    }
    run(0);
    static const embed_u8 LATE[8] = {0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7};
    embed_u8 late[1500];
    const embed_word late_len = make_min_initial(late, EMBED_SIZEOF(late), LATE, EMBED_SIZEOF(LATE));
    feed(late, late_len, "192.0.2.11", 40001, 1);
    TEST_ASSERT_NULL(protocore_quic_server_h3(PROTOCORE_QUIC_MAX_CONNS + 1u)); // each entry is in use

    // RFC 9000 sec 5.2.2: "it SHOULD send an Initial packet containing a CONNECTION_CLOSE frame with error code
    // CONNECTION_REFUSED".
    TEST_ASSERT_EQUAL_INT(1, g_out_n);
    QuicInitialSecrets refused;
    static embed_u8 plain[1500];
    embed_word wire = 0u;
    embed_u8 type = 0u;
    QuicFrameHeader close;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, LATE, EMBED_SIZEOF(LATE), &refused);
    const embed_word opened = open_long(g_out[0], g_out_len[0], &refused.server, plain, &wire, &type);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, opened);
    TEST_ASSERT_EQUAL_UINT8(QUIC_LP_INITIAL, type);
    TEST_ASSERT_EQUAL_UINT(opened, QuicFrame.parse(quic_frame_work, plain, opened, &close));
    TEST_ASSERT_EQUAL_HEX64(QUIC_FT_CONNECTION_CLOSE, close.type);
    TEST_ASSERT_EQUAL_HEX64(PROTOCORE_QUIC_ERR_REFUSED, close.close.error_code);

    // Sec 7.2: a first ID of less than eight octets opens no connection, and it gets no answer.
    dl = make_min_initial(dg, EMBED_SIZEOF(dg), LATE, 7u);
    feed(dg, dl, "192.0.2.11", 40001, 1);
    TEST_ASSERT_EQUAL_INT(0, g_out_n);

    static const embed_u8 FIRST[8] = {0xA0, 0x00, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5};
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, FIRST, EMBED_SIZEOF(FIRST), &init);
    embed_u8 close_frame[32];
    const embed_word close_len = QuicFrame.build_connection_close(
        quic_frame_work, close_frame, EMBED_SIZEOF(close_frame), EMBED_FALSE, 0, 0, EMBED_NULL, 0);
    dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, FIRST, EMBED_SIZEOF(FIRST), CLIENT_SCID,
                    EMBED_SIZEOF(CLIENT_SCID), 1, &init.client, close_frame, close_len);
    feed(dg, dl, "192.0.2.10", 40000, 2);
    feed(late, late_len, "192.0.2.11", 40001, 3);
    TEST_ASSERT_NOT_NULL(protocore_quic_server_h3(PROTOCORE_QUIC_MAX_CONNS + 1u));
    QuicServer.stop(protocore_quic_server_span());
}

void test_quic_server_close_reaped_before_idle()
{
    fill();
    embed_u32 now = 5000;

    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = app_field;
    QuicServer.begin_args.on_request = app_request;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    embed_u8 frames0[64];
    embed_word quic_frame_n = QuicFrame.build_padding(quic_frame_work, frames0, EMBED_SIZEOF(frames0), 20);
    embed_word fl0 = quic_frame_n;
    embed_u8 dg0[1500];
    embed_word dl0 = build_long(dg0, EMBED_SIZEOF(dg0), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames0, fl0);
    feed(dg0, dl0, "192.0.2.20", 40010, now);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    embed_u8 cc_frames[64];
    quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, cc_frames, EMBED_SIZEOF(cc_frames), EMBED_FALSE, 0,
                                                    0, EMBED_NULL, 0);
    embed_word cc_len = quic_frame_n;
    embed_u8 dg1[1500];
    embed_word dl1 = build_long(dg1, EMBED_SIZEOF(dg1), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                EMBED_SIZEOF(CLIENT_SCID), 1, &init.client, cc_frames, cc_len);
    now += 5;
    feed(dg1, dl1, "192.0.2.20", 40010, now);
    // Sec 10.2: the entry stays for three Probe Timeouts. A late copy of the first packet then opens no second
    // connection.
    now += 3u * 999u - 1u; // the client gave no parameters, and the path has no measure (RFC 9002 sec 6.2.2)
    feed(dg0, dl0, "192.0.2.20", 40010, now);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);
    TEST_ASSERT_EQUAL_INT(0, (int)protocore_net_host_udp_sent());
    run(now + 1u);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(0, QuicServer.u8);

    QuicServer.stop(protocore_quic_server_span());
}

void test_quic_server_on_request_null()
{
    fill();

    QuicServerConfig scfg;
    config(&scfg, test_rng);
    QuicServer.begin_args.port = H3_PORT;
    QuicServer.begin_args.cfg = &scfg;
    QuicServer.begin_args.on_field = EMBED_NULL;
    QuicServer.begin_args.on_request = EMBED_NULL;
    QuicServer.begin_args.app = EMBED_NULL;
    QuicServer.begin(protocore_quic_server_span());
    TEST_ASSERT_TRUE(QuicServer.ok);

    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, EMBED_SIZEOF(CLIENT_SCID));
    ctp.initial_max_data = 524288;
    ctp.initial_max_sd_bidi_local = 131072;
    ctp.initial_max_sd_uni = 1024;
    embed_u8 ctpe[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctpe, EMBED_SIZEOF(ctpe));
    embed_word ctpl = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    embed_u8 ch[512];
    embed_word chl = build_client_hello(ch, client_pub, ctpe, ctpl);
    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, ch, chl);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames, fl);

    feed(dg, dl, "192.0.2.10", 40000, 0);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);
    TEST_ASSERT_GREATER_THAN(0, g_out_n);

    embed_u8 plain[2048], sh[512], hsf[1024];
    embed_word wire = 0;
    embed_u8 ty = 0;
    embed_word pt = open_long(g_out[0], g_out_len[0], &init.server, plain, &wire, &ty);
    embed_word shl = extract_crypto(plain, pt, sh);
    embed_u8 server_pub[32], ecdhe[32];
    x25519.public_key(tw, SERVER_PRIV, server_pub);
    (void)x25519.shared(tw, CLIENT_PRIV, server_pub, ecdhe);
    embed_u8 *t;
    embed_u8 chsh[32], chsf[32];
    t = tw_t;
    sha256.begin(t);
    sha256.take(t, ch, chl);
    sha256.take(t, sh, shl);
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = chsh, .at = sha256.finish(t),
                   .size = (embed_word)IDEMIP_SHA256_LEN);
    }
    Tls13KeySchedule cks;
    static embed_u8 ks_store_900[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_900;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = chsh;
    Tls13Ks.handshake(EMBED_NULL);
    QuicPacketKeys hs_s, hs_c, ap_c;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_HS, &hs_s);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_HS, &hs_c);
    embed_word hw = 0;
    embed_u8 hty = 0;
    embed_word hpt = open_long(g_out[0] + wire, g_out_len[0] - wire, &hs_s, plain, &hw, &hty);
    embed_word hsfl = extract_crypto(plain, hpt, hsf);
    sha256.take(t, hsf, hsfl);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = chsf, .at = sha256.finish(t), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = chsf;
    Tls13Ks.master(EMBED_NULL);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_AP, &ap_c);

    embed_u8 ifr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, ifr, EMBED_SIZEOF(ifr), 0, 0, 0);
    embed_word ifl = quic_frame_n;
    embed_u8 idg[256];
    embed_word idl = build_long(idg, EMBED_SIZEOF(idg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                EMBED_SIZEOF(CLIENT_SCID), 1, &init.client, ifr, ifl);
    embed_u8 cfin[36] = {TLS_HS_FINISHED, 0x00, 0x00, 0x20};
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.finished_args.base_secret = cks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = chsf;
    Tls13KsV.finished_args.out = cfin + 4;
    Tls13Ks.finished_mac(EMBED_NULL);
    embed_u8 hfr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, hfr, EMBED_SIZEOF(hfr), 0, 0, 0);
    embed_word hfl = quic_frame_n;
    quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, hfr + hfl, EMBED_SIZEOF(hfr) - hfl, 0, cfin, EMBED_SIZEOF(cfin));
    hfl += quic_frame_n;
    embed_word hdl = build_long(idg + idl, EMBED_SIZEOF(idg) - idl, QUIC_LP_HANDSHAKE, ODCID, EMBED_SIZEOF(ODCID),
                                CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 0, &hs_c, hfr, hfl);
    feed(idg, idl + hdl, "192.0.2.10", 40000, 0);

    embed_u8 block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, EMBED_SIZEOF(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":method", 7, "GET", 3);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":path", 5, "/hello", 6);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, EMBED_SIZEOF(block) - bp, ":authority", 10, "h3.test", 7);
    bp += qpack_n;
    embed_u8 h3req[256];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, h3req, EMBED_SIZEOF(h3req), block, bp);
    embed_word h3l = h3_frame_n;
    embed_u8 sfr[300];
    quic_frame_n = QuicFrame.build_stream(quic_frame_work, sfr, EMBED_SIZEOF(sfr), 0, 0, h3req, h3l, EMBED_TRUE);
    embed_word sfrl = quic_frame_n;
    embed_u8 s1[512];
    embed_word s1l = build_short(s1, EMBED_SIZEOF(s1), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 0, &ap_c, sfr, sfrl);

    feed(s1, s1l, "192.0.2.10", 40000, 0);

    TEST_ASSERT_EQUAL_STRING("", g_method);
    QuicServer.active_conns(protocore_quic_server_span());
    TEST_ASSERT_EQUAL_UINT8(1, QuicServer.u8);

    QuicServer.stop(protocore_quic_server_span());
}
