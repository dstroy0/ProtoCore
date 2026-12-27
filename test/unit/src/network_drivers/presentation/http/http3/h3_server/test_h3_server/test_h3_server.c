// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/h3_frame/h3_frame.h"
#include "network_drivers/presentation/http/http3/h3_server/h3_server.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_server/quic_server.h"
#include "network_drivers/presentation/http/http3/quic_tp/quic_tp.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"
#include "network_drivers/session/session.h" // http_h3 / http_resp_sink: HTTP's per-slot state
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/udp/server/server.h"
#include "protocore.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/sha256.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/transport/udp/udp.h"
#include "protocore_net_host.h"
#include <unity.h>

static uint8_t qpack_work[16]; // the borrow an entry takes; Qpack never reads it

static uint8_t quic_crypto_work[16]; // the borrow an entry takes; QuicCrypto never reads it

static uint8_t quic_packet_work[16]; // the borrow an entry takes; QuicPacket never reads it

static uint8_t quic_frame_work[16]; // the borrow an entry takes; QuicFrame never reads it

static uint8_t quic_tp_work[16]; // the borrow an entry takes; QuicTp never reads it

static uint8_t h3_frame_work[16]; // the borrow an entry takes; H3Frame never reads it

static uint8_t quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

static uint8_t tw[4096];
static uint8_t tw_t[4096];

#define H3_PORT 443

void setUp()
{
    // Every case starts with no listener and no HTTP/3 certificate. Thus what one begins does not
    // decide what the next one sees. test_h3_begin_edges asks proto_begin for NO_LISTENERS, which
    // is only the answer from that state.
    protocore_server_reset();
}
void tearDown()
{
}

static const uint8_t CERT[48] = {0x30, 0x2e, 0x02, 0x01, 0x02};
static uint8_t SERVER_SEED[32], CLIENT_PRIV[32];
static const uint8_t ODCID[8] = {0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8};
static const uint8_t CLIENT_SCID[4] = {0xc1, 0xc2, 0xc3, 0xc4};

typedef struct
{
    char *s;
} H3StatusCtx;

static embed_bool h3_take_status(void *c, const char *nm, embed_word nl, const char *v, embed_word vl)
{
    if (nl == 7 && ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (nm), .other = (":status"), .bytes = (7))) == 0)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (((H3StatusCtx *)c)->s), .src = (v), .bytes = (vl));
        ((H3StatusCtx *)c)->s[vl] = 0;
    }
    return EMBED_TRUE;
}

static embed_bool g_handler_ran = EMBED_FALSE;
static void h_hello(uint8_t slot, HttpReq *req)
{
    g_handler_ran = EMBED_TRUE;
    TEST_ASSERT_EQUAL_STRING("/hello", req->path);
    send_text(slot, 200, "text/plain", "bridged h3");
}

static uint8_t g_out[16][1500];
static embed_word g_out_len[16];
static int g_out_n;

static void harvest(void)
{
    g_out_n = 0;
    for (embed_word i = 0; i < protocore_net_host_udp_count() && g_out_n < 16; i++)
    {
        const protocore_net_host_dgram *d = protocore_net_host_udp_at(i);
        if (d->len <= sizeof(g_out[0]))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_out[g_out_n]), .src = (d->data), .bytes = (d->len));
            g_out_len[g_out_n] = d->len;
            g_out_n++;
        }
    }
}

static void feed(const uint8_t *dg, embed_word len, const char *ip, uint16_t port)
{
    protocore_net_host_udp_reset();
    TEST_ASSERT_TRUE(protocore_net_host_udp_deliver(H3_PORT, ip, port, (void *)dg, (uint16_t)len));
    service_once(0);
    UdpListener.poll(protocore_udp_listener_span());
    harvest();
}

static void fill()
{
    for (int i = 0; i < 32; i++)
    {
        SERVER_SEED[i] = (uint8_t)(0x80 + i);
        CLIENT_PRIV[i] = (uint8_t)(0x01 + i);
    }
    g_handler_ran = EMBED_FALSE;
    g_out_n = 0;
}

static void wr_pn(uint8_t *o, uint64_t pn, uint8_t pn_len)
{
    for (uint8_t i = 0; i < pn_len; i++)
    {
        o[i] = (uint8_t)(pn >> (8 * (pn_len - 1 - i)));
    }
}
static embed_word build_long(uint8_t *out, embed_word cap, uint8_t type, const uint8_t *dcid, uint8_t dcl,
                             const uint8_t *scid, uint8_t scl, uint64_t pn, QuicPacketKeys *keys, const uint8_t *frames,
                             embed_word frame_len)
{
    uint8_t quic_packet_u8 = QuicPacket.pn_length(quic_packet_work, pn, -1);
    uint8_t pn_len = quic_packet_u8;
    embed_word quic_packet_n =
        QuicPacket.build_long_header(quic_packet_work, out, cap, type, QUIC_VERSION_1, dcid, dcl, scid, scl, pn_len);
    embed_word p = quic_packet_n;
    if (type == QUIC_LP_INITIAL)
    {
        embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, out + p, cap - p, 0);
        p += quic_varint_n;
    }
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, out + p, cap - p, (uint64_t)pn_len + frame_len + 16);
    p += quic_varint_n;
    embed_word pn_off = p;
    wr_pn(out + p, pn, pn_len);
    p += pn_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (frames), .bytes = (frame_len));
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, out, cap, pn_off, pn_len, pn, frame_len, keys, EMBED_TRUE);
    return quic_crypto_n;
}
static embed_word build_short(uint8_t *out, embed_word cap, const uint8_t *dcid, uint8_t dcl, uint64_t pn,
                              QuicPacketKeys *keys, const uint8_t *frames, embed_word frame_len)
{
    uint8_t quic_packet_u8 = QuicPacket.pn_length(quic_packet_work, pn, -1);
    uint8_t pn_len = quic_packet_u8;
    out[0] = (uint8_t)(0x40 | (pn_len - 1));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + 1), .src = (dcid), .bytes = (dcl));
    embed_word pn_off = 1 + dcl;
    wr_pn(out + pn_off, pn, pn_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + pn_off + pn_len), .src = (frames), .bytes = (frame_len));
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, out, cap, pn_off, pn_len, pn, frame_len, keys, EMBED_FALSE);
    return quic_crypto_n;
}
static embed_word open_long(const uint8_t *dg, embed_word len, QuicPacketKeys *keys, uint8_t *plain, embed_word *wire,
                            uint8_t *type)
{
    QuicLongHeader h;
    embed_bool quic_packet_ok = QuicPacket.parse_long_header(quic_packet_work, dg, len, &h);
    TEST_ASSERT_TRUE(quic_packet_ok);
    *type = h.type;
    embed_word off = h.hdr_len;
    if (h.type == QUIC_LP_INITIAL)
    {
        uint64_t tl = 0;
        embed_word c = 0;
        QuicVarint.decode(quic_varint_work, dg + off, len - off, &tl, &c);
        off += c + (embed_word)tl;
    }
    uint64_t length = 0;
    embed_word c = 0;
    QuicVarint.decode(quic_varint_work, dg + off, len - off, &length, &c);
    off += c;
    *wire = off + (embed_word)length;
    static uint8_t work[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (work), .src = (dg), .bytes = (*wire));
    uint64_t pn = 0;
    embed_word quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, work, off, (embed_word)length, 0, keys, EMBED_TRUE, plain, &pn);
    return quic_crypto_n;
}
static embed_word open_short(const uint8_t *dg, embed_word len, uint8_t dcl, QuicPacketKeys *keys, uint8_t *plain)
{
    static uint8_t work[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (work), .src = (dg), .bytes = (len));
    uint64_t pn = 0;
    embed_word quic_crypto_n =
        QuicCrypto.packet_unprotect(quic_crypto_work, work, 1 + dcl, len - (1 + dcl), 0, keys, EMBED_FALSE, plain, &pn);
    return quic_crypto_n;
}
static embed_word extract_crypto(const uint8_t *p, embed_word len, uint8_t *out)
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

static embed_bool server_pub_from_sh(const uint8_t *sh, embed_word shl, uint8_t out[32])
{
    for (embed_word i = 0; i + 4 + 32 <= shl; i++)
    {
        if (sh[i] == 0x00 && sh[i + 1] == 0x1d && sh[i + 2] == 0x00 && sh[i + 3] == 0x20)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (sh + i + 4), .bytes = (32));
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}
// Put the Source Connection ID of the client into its parameters, as RFC 9000 sec 7.3 tells.
static void own_scid(QuicTransportParams *tp, uint8_t len)
{
    tp->has_initial_scid = EMBED_TRUE;
    tp->initial_scid_len = len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tp->initial_scid, .src = CLIENT_SCID, .bytes = len);
}

static embed_word build_client_hello(uint8_t *out, const uint8_t client_pub[32], const uint8_t *tp, embed_word tp_len)
{
    embed_word p = 0;
    out[p++] = TLS_HS_CLIENT_HELLO;
    embed_word hs = p;
    p += 3;
    out[p++] = 0x03;
    out[p++] = 0x03;
    for (int i = 0; i < 32; i++)
    {
        out[p++] = (uint8_t)i;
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
    static const uint8_t sv[] = {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04};
    static const uint8_t sg[] = {0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d};
    static const uint8_t sa[] = {0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07};
    static const uint8_t ks[] = {0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20};
    static const uint8_t al[] = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (sv), .bytes = (sizeof(sv)));
    p += sizeof(sv);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (sg), .bytes = (sizeof(sg)));
    p += sizeof(sg);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (sa), .bytes = (sizeof(sa)));
    p += sizeof(sa);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (ks), .bytes = (sizeof(ks)));
    p += sizeof(ks);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (client_pub), .bytes = (32));
    p += 32;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (al), .bytes = (sizeof(al)));
    p += sizeof(al);
    out[p++] = 0x00;
    out[p++] = 0x39;
    out[p++] = (uint8_t)(tp_len >> 8);
    out[p++] = (uint8_t)tp_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (tp), .bytes = (tp_len));
    p += tp_len;
    uint16_t el = (uint16_t)(p - ext - 2);
    out[ext] = (uint8_t)(el >> 8);
    out[ext + 1] = (uint8_t)el;
    uint32_t hl = (uint32_t)(p - hs - 3);
    out[hs] = (uint8_t)(hl >> 16);
    out[hs + 1] = (uint8_t)(hl >> 8);
    out[hs + 2] = (uint8_t)hl;
    return p;
}

static embed_bool response_ok(QuicPacketKeys *ap_s)
{
    uint8_t plain[2048];
    for (int d = 0; d < g_out_n; d++)
    {
        embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, g_out[d][0]);
        if (quic_packet_ok)
        {
            continue;
        }
        embed_word p2 = open_short(g_out[d], g_out_len[d], sizeof(CLIENT_SCID), ap_s, plain);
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
            const uint8_t *sp = f.stream.data;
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
                const uint8_t *hp = sp + so + hf.header_len;
                if (hf.type == H3_HEADERS)
                {
                    char sc[128];
                    H3StatusCtx e = {status};
                    Qpack.decode(qpack_work, hp, (embed_word)hf.length, sc, sizeof(sc), h3_take_status, &e);
                }
                else if (hf.type == H3_DATA)
                {
                    if (hf.length == 10 && ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (hp), .other = ("bridged h3"),
                                                            .bytes = (10))) == 0)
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

void test_h3_request_served_by_route()
{
    fill();

    on_http("/hello", HTTP_GET, h_hello);
    TEST_ASSERT_TRUE(protocore_h3_cert(CERT, sizeof(CERT), SERVER_SEED, 443));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, proto_begin(NULL));

    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, sizeof(ODCID), &init);

    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, sizeof(CLIENT_SCID));
    ctp.initial_max_data = 524288;
    ctp.initial_max_sd_bidi_local = 131072;
    ctp.initial_max_sd_uni = 1024;
    uint8_t ctpe[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctpe, sizeof(ctpe));
    embed_word ctpl = quic_tp_n;
    uint8_t client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    uint8_t ch[512];
    embed_word chl = build_client_hello(ch, client_pub, ctpe, ctpl);
    uint8_t frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, sizeof(frames), 0, ch, chl);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (uint8_t)(0), .bytes = (1100 - fl));
    fl = 1100;
    uint8_t dg[1500];
    embed_word dl = build_long(dg, sizeof(dg), QUIC_LP_INITIAL, ODCID, sizeof(ODCID), CLIENT_SCID, sizeof(CLIENT_SCID),
                               0, &init.client, frames, fl);
    feed(dg, dl, "192.0.2.10", 40000);
    TEST_ASSERT_GREATER_THAN(0, g_out_n);

    QuicLongHeader sh_hdr;
    embed_bool quic_packet_ok = QuicPacket.parse_long_header(quic_packet_work, g_out[0], g_out_len[0], &sh_hdr);
    TEST_ASSERT_TRUE(quic_packet_ok);
    uint8_t server_scid[QUIC_MAX_CID_LEN];
    uint8_t server_scid_len = sh_hdr.scid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (server_scid), .src = (sh_hdr.scid), .bytes = (server_scid_len));

    uint8_t plain[2048], sh[512], hsf[1024];
    embed_word wire = 0;
    uint8_t ty = 0;
    embed_word pt = open_long(g_out[0], g_out_len[0], &init.server, plain, &wire, &ty);
    embed_word shl = extract_crypto(plain, pt, sh);
    uint8_t server_pub[32], ecdhe[32];
    TEST_ASSERT_TRUE(server_pub_from_sh(sh, shl, server_pub));
    (void)x25519.shared(tw, CLIENT_PRIV, server_pub, ecdhe);
    uint8_t *t;
    uint8_t chsh[32], chsf[32];
    t = tw_t;
    sha256.begin(t);
    sha256.take(t, ch, chl);
    sha256.take(t, sh, shl);
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = chsh, .at = sha256.finish(t),
                   .size = (embed_word)IDEMIP_SHA256_LEN);
    }
    Tls13KeySchedule cks;
    static uint8_t ks_store_408[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_408;
    Tls13Ks.early(NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13KsV.step.ch_sh_hash = chsh;
    Tls13Ks.handshake(NULL);
    QuicPacketKeys hs_s, hs_c, ap_s, ap_c;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_HS, &hs_s);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_HS, &hs_c);
    embed_word hw = 0;
    uint8_t hty = 0;
    embed_word hpt = open_long(g_out[0] + wire, g_out_len[0] - wire, &hs_s, plain, &hw, &hty);
    embed_word hsfl = extract_crypto(plain, hpt, hsf);
    sha256.take(t, hsf, hsfl);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = chsf, .at = sha256.finish(t), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = chsf;
    Tls13Ks.master(NULL);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_AP, &ap_s);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_AP, &ap_c);

    uint8_t ifr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, ifr, sizeof(ifr), 0, 0, 0);
    embed_word ifl = quic_frame_n;
    uint8_t idg[256];
    embed_word idl = build_long(idg, sizeof(idg), QUIC_LP_INITIAL, ODCID, sizeof(ODCID), CLIENT_SCID,
                                sizeof(CLIENT_SCID), 1, &init.client, ifr, ifl);
    uint8_t cfin[36] = {TLS_HS_FINISHED, 0x00, 0x00, 0x20};
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.finished_args.base_secret = cks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = chsf;
    Tls13KsV.finished_args.out = cfin + 4;
    Tls13Ks.finished_mac(NULL);
    uint8_t hfr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, hfr, sizeof(hfr), 0, 0, 0);
    embed_word hfl = quic_frame_n;
    quic_frame_n = QuicFrame.build_crypto(quic_frame_work, hfr + hfl, sizeof(hfr) - hfl, 0, cfin, sizeof(cfin));
    hfl += quic_frame_n;
    embed_word hdl = build_long(idg + idl, sizeof(idg) - idl, QUIC_LP_HANDSHAKE, ODCID, sizeof(ODCID), CLIENT_SCID,
                                sizeof(CLIENT_SCID), 0, &hs_c, hfr, hfl);
    feed(idg, idl + hdl, "192.0.2.10", 40000);

    uint8_t block[128];
    embed_word qpack_n = Qpack.encode_prefix(qpack_work, block, sizeof(block));
    embed_word bp = qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, sizeof(block) - bp, ":method", 7, "GET", 3);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, sizeof(block) - bp, ":scheme", 7, "https", 5);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, sizeof(block) - bp, ":path", 5, "/hello", 6);
    bp += qpack_n;
    qpack_n = Qpack.encode_header(qpack_work, block + bp, sizeof(block) - bp, ":authority", 10, "h3.test", 7);
    bp += qpack_n;
    uint8_t h3req[256];
    embed_word h3_frame_n = H3Frame.build_headers(h3_frame_work, h3req, sizeof(h3req), block, bp);
    embed_word h3l = h3_frame_n;
    uint8_t sfr[300];
    quic_frame_n = QuicFrame.build_stream(quic_frame_work, sfr, sizeof(sfr), 0, 0, h3req, h3l, EMBED_TRUE);
    embed_word sfrl = quic_frame_n;
    uint8_t s1[512];
    embed_word s1l = build_short(s1, sizeof(s1), server_scid, server_scid_len, 0, &ap_c, sfr, sfrl);

    feed(s1, s1l, "192.0.2.10", 40000);

    TEST_ASSERT_TRUE(g_handler_ran);
    TEST_ASSERT_TRUE(response_ok(&ap_s));
    TEST_ASSERT_EQUAL_UINT8(0, http_h3[PROTOCORE_H3_DISPATCH_SLOT]);

    QuicServer.stop(protocore_quic_server_span());
}

void test_h3_begin_edges()
{

    TEST_ASSERT_EQUAL_INT32((int32_t)PROTOCORE_ERR_NO_LISTENERS, proto_begin(NULL));

    TEST_ASSERT_EQUAL_INT32((int32_t)PROTOCORE_OK, begin_http(8080, NULL));

    service_once(0);
    service_once(1);
}

static embed_bool g_empty_ran = EMBED_FALSE;
static void h_empty(uint8_t slot, HttpReq *)
{
    g_empty_ran = EMBED_TRUE;
    send_empty(slot, 204);
}

// A connection that the server does not have. The answer goes nowhere, and the access log has its status.
#define CID 0xDEADBEEFu

static int g_status;
static void log_status(const char *method, const char *path, int status, int body_len)
{
    (void)method;
    (void)path;
    (void)body_len;
    g_status = status;
}

typedef struct
{
    const char *name;
    const char *value;
} Field;

static void give(uint64_t sid, const char *name, const char *value)
{
    protocore_h3_server_field(NULL, CID, sid, name, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = 64u),
                              value, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = 1024u));
}

// Run one request with the ordinary fields of @p more, which a NULL name ends. The result is the status.
static int ask(const char *method, const char *path, const Field *more, const uint8_t *body, embed_word body_len)
{
    g_status = 0;
    on_request_log(log_status);
    g_handler_ran = EMBED_FALSE;
    give(0, ":method", method);
    give(0, ":scheme", "https");
    give(0, ":authority", "h3.test");
    give(0, ":path", path);
    for (; more != NULL && more->name != NULL; more++)
    {
        give(0, more->name, more->value);
    }
    protocore_h3_server_request(NULL, CID, 0, body, body_len);
    return g_status;
}

// The HTTP/1.1 server refuses a text past its field. HTTP/3 gives the same status, and the handler does not run.
void test_h3_a_request_past_a_bound_is_refused()
{
    static char text[BODY_BUF_SIZE + 2];
    fill();
    on_http("/*", HTTP_GET, h_empty);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = text, .val = (uint8_t)'p', .bytes = sizeof(text) - 1u);
    text[0] = '/';
    text[MAX_PATH_LEN] = '\0';
    g_empty_ran = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(414, ask("GET", text, NULL, NULL, 0));
    text[1] = '?';
    text[MAX_PATH_LEN] = 'p';
    text[MAX_QUERY_LEN + 2] = '\0';
    TEST_ASSERT_EQUAL_INT(414, ask("GET", text, NULL, NULL, 0));
    text[MAX_QUERY_LEN + 2] = 'p';
    TEST_ASSERT_EQUAL_INT(400, ask("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "/x", NULL, NULL, 0));
    TEST_ASSERT_EQUAL_INT(413, ask("GET", "/x", NULL, (const uint8_t *)text, BODY_BUF_SIZE + 1u));
    const Field large[] = {{"content-length", "4294967296"}, {NULL, NULL}};
    TEST_ASSERT_EQUAL_INT(413, ask("GET", "/x", large, NULL, 0));
    TEST_ASSERT_FALSE(g_empty_ran);
    TEST_ASSERT_EQUAL_INT(204, ask("GET", "/x", NULL, (const uint8_t *)text, BODY_BUF_SIZE));
    TEST_ASSERT_TRUE(g_empty_ran);
}

// RFC 9114 sec 4.1.2, 4.2 and 4.3: a malformed request gets a 400, and the handler does not run.
void test_h3_a_malformed_request_is_refused()
{
    static const Field BAD[][2] = {{{"connection", "close"}, {NULL, NULL}}, {{"te", "gzip"}, {NULL, NULL}},
                                   {{"Accept", "*/*"}, {NULL, NULL}},       {{":path", "/b"}, {NULL, NULL}},
                                   {{"content-length", "5"}, {NULL, NULL}}, {{"content-length", "x"}, {NULL, NULL}},
                                   {{"accept", " a"}, {NULL, NULL}},        {{":new", "a"}, {NULL, NULL}}};
    fill();
    on_http("/hello", HTTP_GET, h_hello);
    for (embed_word k = 0u; k < sizeof(BAD) / sizeof(BAD[0]); k++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(400, ask("GET", "/hello", BAD[k], (const uint8_t *)"body", 4), BAD[k][0].name);
        TEST_ASSERT_FALSE(g_handler_ran);
    }
    // Sec 4.3.1: a request without its :method, and one without a field.
    give(0, ":scheme", "https");
    give(0, ":path", "/hello");
    protocore_h3_server_request(NULL, CID, 0, NULL, 0);
    TEST_ASSERT_EQUAL_INT(400, g_status);
    g_status = 0;
    protocore_h3_server_request(NULL, CID, 0, NULL, 0);
    TEST_ASSERT_EQUAL_INT(400, g_status);
    TEST_ASSERT_FALSE(g_handler_ran);
}

static char g_seen[4][64];
static embed_word g_seen_body;
static void h_fields(uint8_t slot, HttpReq *req)
{
    static const char *const NAMES[4] = {"Host", "Cookie", "X-Token", "User-Agent"};
    for (embed_word k = 0u; k < 4u; k++)
    {
        const char *const value = HttpParser.get_header(protocore_http_parser_span(), req, NAMES[k]);
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = g_seen[k], .src = value != NULL ? value : "none",
                   .cap = sizeof(g_seen[k]));
    }
    g_seen_body = req->body_len;
    send_text(slot, 200, "text/plain", "ok");
}

// The handler reads each header of the request, as with HTTP/1.1 and HTTP/2. A request that never ended leaves none of
// its fields in the next one.
void test_h3_the_handler_reads_the_headers()
{
    fill();
    on_http("/fields", HTTP_POST, h_fields);
    give(4, ":method", "GET");
    give(4, "user-agent", "from the request before");
    const Field more[] = {
        {"cookie", "id=7"}, {"x-token", "abc"}, {"content-length", "4"}, {"te", "trailers"}, {NULL, NULL}};
    TEST_ASSERT_EQUAL_INT(200, ask("POST", "/fields", more, (const uint8_t *)"body", 4));
    TEST_ASSERT_EQUAL_STRING("h3.test", g_seen[0]);
    TEST_ASSERT_EQUAL_STRING("id=7", g_seen[1]);
    TEST_ASSERT_EQUAL_STRING("abc", g_seen[2]);
    TEST_ASSERT_EQUAL_STRING("none", g_seen[3]);
    TEST_ASSERT_EQUAL_UINT(4, g_seen_body);
}

void test_h3_dispatch_edges()
{
    fill();
    on_http("/hello", HTTP_GET, h_hello);
    on_http("/empty", HTTP_GET, h_empty);

    TEST_ASSERT_FALSE(protocore_h3_cert(NULL, sizeof(CERT), SERVER_SEED, 443));
    TEST_ASSERT_FALSE(protocore_h3_cert(CERT, 0, SERVER_SEED, 443));
    TEST_ASSERT_FALSE(protocore_h3_cert(CERT, sizeof(CERT), NULL, 443));

    TEST_ASSERT_EQUAL_INT(200, ask("GET", "/hello?a=1&b=2", NULL, NULL, 0));
    TEST_ASSERT_TRUE(g_handler_ran);
    g_empty_ran = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(204, ask("GET", "/empty", NULL, NULL, 0));
    TEST_ASSERT_TRUE(g_empty_ran);

    http_resp_sink[0] = NULL;
    conn_pool[0].pcb = NULL;
    send_text(0, 200, "text/plain", "x");
    send_empty(0, 204);
}
