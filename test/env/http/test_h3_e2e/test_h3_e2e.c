// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/h3_conn/h3_conn.h"
#include "network_drivers/presentation/http/http3/h3_frame/h3_frame.h"
#include "network_drivers/presentation/http/http3/qpack/qpack.h"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.h"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_tls/quic_tls.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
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
}
void tearDown()
{
}

typedef struct
{
    char *s;
} H3StatusCtx;

static embed_bool h3_take_status(void *c, const char *nm, embed_word nl, const char *v, embed_word vl)
{
    if (nl == 7 && ((int)protocore_octets_eq(nm, ":status", 7)))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (((H3StatusCtx *)c)->s), .src = (v), .bytes = (vl));
        ((H3StatusCtx *)c)->s[vl] = 0;
    }
    return EMBED_TRUE;
}

static const embed_u8 CERT[48] = {0x30, 0x2e, 0x02, 0x01, 0x02};
static embed_u8 SERVER_PRIV[32], SERVER_SEED[32], SERVER_RANDOM[32], CLIENT_PRIV[32];
static const embed_u8 ODCID[8] = {0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8};
static const embed_u8 CLIENT_SCID[4] = {0xc1, 0xc2, 0xc3, 0xc4};
static const embed_u8 SERVER_SCID[4] = {0x51, 0x52, 0x53, 0x54};

// The address of the client, and the generator for a path test. This client does not move.
static const QuicPeer CLIENT = {.ip = "192.0.2.1", .port = 5000u};

static embed_bool draw(embed_u8 *out, embed_word len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x5Au, .bytes = len);
    return EMBED_TRUE;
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

static void app_field(void *, embed_u8 *, embed_u64, const char *name, embed_word nlen, const char *value,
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

static void app_request(void *app, embed_u8 *h3, embed_u64 sid, const embed_u8 *, embed_word)
{
    (void)app;
    (void)answer(h3, sid, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", (const embed_u8 *)"hello h3", 8);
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
}

static void wr_pn(embed_u8 *o, embed_u64 pn, embed_u8 pn_len)
{
    for (embed_u8 i = 0; i < pn_len; i++)
    {
        o[i] = (embed_u8)(pn >> (8 * (pn_len - 1 - i)));
    }
}
static embed_word build_long(embed_u8 *out, embed_word cap, embed_u8 type, const embed_u8 *dcid, embed_u8 dcl,
                             const embed_u8 *scid, embed_u8 scl, embed_u64 pn, QuicPacketKeys *keys,
                             const embed_u8 *frames, embed_word frame_len)
{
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
static embed_u64 g_server_pn; // the number of the last 1-RTT packet of the server

static embed_word open_short(const embed_u8 *dg, embed_word len, embed_u8 dcl, QuicPacketKeys *keys, embed_u8 *plain)
{
    static embed_u8 work[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (work), .src = (dg), .bytes = (len));
    embed_word quic_crypto_n = QuicCrypto.packet_unprotect(quic_crypto_work, work, 1 + dcl, len - (1 + dcl), 0, keys,
                                                           EMBED_FALSE, plain, &g_server_pn);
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

void test_http3_get_end_to_end()
{
    fill();

    // The server
    QuicTlsConfig cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cfg)));
    cfg.cert_der = CERT;
    cfg.cert_len = EMBED_SIZEOF(CERT);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cfg.ed25519_seed), .src = (SERVER_SEED), .bytes = (32));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cfg.ephemeral_priv), .src = (SERVER_PRIV), .bytes = (32));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cfg.random), .src = (SERVER_RANDOM), .bytes = (32));
    QuicTp.defaults(quic_tp_work, &cfg.params);
    cfg.params.initial_max_data = 1048576;
    cfg.params.initial_max_sd_bidi_remote = 262144;
    cfg.params.initial_max_streams_bidi = 8;

    static embed_u8 qc_ctx[PROTOCORE_QUIC_CONN_CTX_BORROW];
    static embed_u8 qc_b[PROTOCORE_QUIC_CONN_BORROW];
    QuicConnV.bind.b = qc_b;
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.peer = &CLIENT;
    QuicConnV.init_args.draw = draw;
    QuicConnV.recv_args.peer = &CLIENT;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    QuicConn.init(qc_ctx);
    static embed_u8 h3_b[PROTOCORE_H3_CONN_BORROW];
    H3ConnV.bind.qc = qc_ctx;
    H3ConnV.app_args.on_field = app_field;
    H3ConnV.app_args.on_request = app_request;
    H3ConnV.app_args.app = EMBED_NULL;
    H3Conn.init(h3_b);

    // The client: its Initial packet has the ClientHello with the transport parameters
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
    fl = 1170; // RFC 9000 sec 14.1: the datagram has 1200 octets or more
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames, fl);
    QuicConnV.bind.b = qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(qc_ctx);

    // The flight of the server: the ServerHello, then the messages under the handshake keys
    embed_u8 sdg[1500], plain[2048], sh[512], hsf[1024];
    QuicConnV.bind.b = qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(qc_ctx);
    embed_word sl = QuicConnV.n;
    embed_word wire = 0;
    embed_u8 ty = 0;
    embed_word pt = open_long(sdg, sl, &init.server, plain, &wire, &ty);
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
    static embed_u8 ks_store_290[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_290;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13KsV.step.ch_sh_hash = chsh;
    Tls13Ks.handshake(EMBED_NULL);
    QuicPacketKeys hs_s, hs_c, ap_s, ap_c;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_HS, &hs_s);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_HS, &hs_c);
    embed_word hw = 0;
    embed_u8 hty = 0;
    embed_word hpt = open_long(sdg + wire, sl - wire, &hs_s, plain, &hw, &hty);
    embed_word hsfl = extract_crypto(plain, hpt, hsf);
    sha256.take(t, hsf, hsfl);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = chsf, .at = sha256.finish(t), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = chsf;
    Tls13Ks.master(EMBED_NULL);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_AP, &ap_s);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_AP, &ap_c);

    // The client acknowledges the flight, and it sends its Finished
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
    QuicConnV.bind.b = qc_b;
    QuicConnV.recv_args.datagram = idg;
    QuicConnV.recv_args.len = idl + hdl;
    QuicConn.recv(qc_ctx);
    QuicConn.is_established(qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.established);

    QuicConnV.bind.b = qc_b;
    // Send until the engine has no datagram left
    do
    {
        QuicConnV.send_args.out = sdg;
        QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
        QuicConn.send(qc_ctx);
        sl = QuicConnV.n;
    } while (sl > 0);

    // The request: a HEADERS frame on the first stream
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
    QuicConnV.bind.b = qc_b;
    QuicConnV.recv_args.datagram = s1;
    QuicConnV.recv_args.len = s1l;
    QuicConn.recv(qc_ctx);

    TEST_ASSERT_EQUAL_STRING("GET", g_method);
    TEST_ASSERT_EQUAL_STRING("/hello", g_path);

    // The answer: the HEADERS frame and the DATA frame come back
    embed_bool got = EMBED_FALSE;
    QuicConnV.bind.b = qc_b;
    // Send until the engine has no datagram left
    for (;;)
    {
        QuicConnV.send_args.out = sdg;
        QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
        QuicConn.send(qc_ctx);
        sl = QuicConnV.n;
        if (sl == 0)
        {
            break;
        }
        embed_word off = 0;
        while (off < sl)
        {
            embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, sdg[off]);
            if (quic_packet_ok)
            {
                embed_word w = 0;
                embed_u8 tt = 0;
                open_long(sdg + off, sl - off, &hs_s, plain, &w, &tt);
                off += w;
                continue;
            }
            embed_word p2 = open_short(sdg + off, sl - off, EMBED_SIZEOF(SERVER_SCID), &ap_s, plain);
            if (p2 == PROTOCORE_WORD_MAX)
            {
                break;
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
                embed_word parsed_n = QuicFrame.parse(quic_frame_work, plain + fo, p2 - fo, &f);
                embed_word n = parsed_n;
                if (!n)
                {
                    break;
                }
                fo += n;
                if (f.type >= QUIC_FT_STREAM && f.type <= QUIC_FT_STREAM + 7 && f.stream.id == 0)
                {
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
                            H3StatusCtx e = {status};
                            Qpack.decode(qpack_work, hp, (embed_word)hf.length, sc, EMBED_SIZEOF(sc), h3_take_status,
                                         &e);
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
                    if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (status), .other = ("200"),
                                     .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) == 0 &&
                        data_ok)
                    {
                        got = EMBED_TRUE;
                    }
                }
            }
            break;
        }
        if (got)
        {
            break;
        }
    }
    TEST_ASSERT_TRUE(got);

    // More requests on the same connection than its table has entries. Each one gets its answer.
    embed_u64 client_pn = 1;
    for (embed_u64 sid = 4; sid <= 100; sid += 4)
    {
        quic_frame_n = QuicFrame.build_ack(quic_frame_work, sfr, EMBED_SIZEOF(sfr), g_server_pn, 0, 0);
        sfrl = quic_frame_n;
        sfrl += QuicFrame.build_stream(quic_frame_work, sfr + sfrl, EMBED_SIZEOF(sfr) - sfrl, sid, 0, h3req, h3l,
                                       EMBED_TRUE);
        s1l = build_short(s1, EMBED_SIZEOF(s1), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), client_pn, &ap_c, sfr, sfrl);
        client_pn++;
        g_path[0] = 0;
        QuicConnV.bind.b = qc_b;
        QuicConnV.recv_args.datagram = s1;
        QuicConnV.recv_args.len = s1l;
        QuicConn.recv(qc_ctx);
        TEST_ASSERT_EQUAL_STRING("/hello", g_path);

        embed_bool answered = EMBED_FALSE;
        for (;;)
        {
            QuicConnV.send_args.out = sdg;
            QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
            QuicConn.send(qc_ctx);
            sl = QuicConnV.n;
            if (sl == 0)
            {
                break;
            }
            const embed_word p2 = open_short(sdg, sl, EMBED_SIZEOF(SERVER_SCID), &ap_s, plain);
            TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, p2);
            embed_word fo = 0;
            while (fo < p2)
            {
                QuicFrameHeader f;
                const embed_word n = QuicFrame.parse(quic_frame_work, plain + fo, p2 - fo, &f);
                TEST_ASSERT_TRUE(n > 0);
                fo += n;
                if (f.type >= QUIC_FT_STREAM && f.type <= QUIC_FT_STREAM + 7 && f.stream.id == sid)
                {
                    answered = (embed_bool)(f.stream.length > 0 && f.stream.fin != 0);
                }
            }
        }
        TEST_ASSERT_TRUE(answered);
    }
    QuicConn.is_closed(qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}
