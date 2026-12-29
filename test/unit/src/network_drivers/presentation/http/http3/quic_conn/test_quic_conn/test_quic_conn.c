// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "src/crypto/asymmetric/x25519.h"
#include "src/sha256.h"
// The packet number spaces, the stream table and the Probe Timeout are private to quic_conn.c. This suite reads them.
// Thus it compiles that file into itself, and quic_conn.h stays the public contract. The src list of the env does not
// have quic_conn.c.
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.c"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_tls/quic_tls.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "shared/octets/octets.h"

#include <unity.h>

static embed_u8 quic_tls_work[16]; // the borrow an entry takes; QuicTlsServer never reads it

static embed_u8 quic_crypto_work[16]; // the borrow an entry takes; QuicCrypto never reads it

static embed_u8 quic_packet_work[16]; // the borrow an entry takes; QuicPacket never reads it

static embed_u8 quic_frame_work[16]; // the borrow an entry takes; QuicFrame never reads it

static embed_u8 quic_tp_work[16]; // the borrow an entry takes; QuicTp never reads it

static embed_u8 quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

// Each connection of the suite takes two spans. One has the context, which is in secure storage on a device and in
// plain storage here. The other has the bytes that it owes its streams.
static embed_u8 g_qc_ctx[PROTOCORE_QUIC_CONN_CTX_BORROW];
static embed_u8 g_qc_b[PROTOCORE_QUIC_CONN_BORROW];
static embed_u8 g_qc2_ctx[PROTOCORE_QUIC_CONN_CTX_BORROW];
static embed_u8 g_qc2_b[PROTOCORE_QUIC_CONN_BORROW];

// The connection each span holds, named as the suite already names it.
#define g_qc (*QUIC_CTX(g_qc_ctx))
#define g_qc2 (*QUIC_CTX(g_qc2_ctx))

// The outcome of the last call of the AEAD.
static embed_bool g_aead_ok;

// The byte span that goes with the context span of a connection. A helper gets the context, and it must bind both.
static embed_u8 *qc_span(const QuicConnCtx *qc)
{
    return (qc == QUIC_CTX(g_qc2_ctx)) ? g_qc2_b : g_qc_b;
}

static embed_u8 tw[4096];
static embed_u8 tw_t[4096];
static embed_u8 tw_tctx[4096];

static void assert_ctx_match(embed_u8 *a, embed_u8 *b)
{
    embed_u8 n12[12] = {0}, zpt[16] = {0}, c1[16], t1[16], c2[16], t2[16];
    g_aead_ok = aes_gcm.seal(a,
                             &(AeadRecord){.nonce = n12,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = EMBED_NULL,
                                           .aad_len = 0,
                                           .in = zpt,
                                           .len = EMBED_SIZEOF(zpt),
                                           .out = c1},
                             t1);
    g_aead_ok = aes_gcm.seal(b,
                             &(AeadRecord){.nonce = n12,
                                           .nonce_len = IDEMIP_AEAD_NONCE_LEN,
                                           .aad = EMBED_NULL,
                                           .aad_len = 0,
                                           .in = zpt,
                                           .len = EMBED_SIZEOF(zpt),
                                           .out = c2},
                             t2);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(c1, c2, EMBED_SIZEOF(c1));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(t1, t2, EMBED_SIZEOF(t1));
}

void setUp()
{
}
void tearDown()
{
}

static const embed_u8 CERT[48] = {0x30, 0x2e, 0x02, 0x01, 0x02};
static embed_u8 SERVER_PRIV[32], SERVER_SEED[32], SERVER_RANDOM[32], CLIENT_PRIV[32];
static const embed_u8 ODCID[8] = {0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8};
static const embed_u8 CLIENT_SCID[4] = {0xc1, 0xc2, 0xc3, 0xc4};
static const embed_u8 SERVER_SCID[4] = {0x51, 0x52, 0x53, 0x54};

static embed_bool g_hs_done;
static embed_u8 g_stream_data[256];
static embed_word g_stream_len;
static embed_u64 g_stream_id;
static embed_bool g_stream_fin;

static void on_hs_done(void *, embed_u8 *)
{
    g_hs_done = EMBED_TRUE;
}
static void on_stream_data(void *, embed_u8 *, embed_u64 id, const embed_u8 *data, embed_word len, embed_bool fin)
{
    g_stream_id = id;
    if (len && g_stream_len + len <= EMBED_SIZEOF(g_stream_data))
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (g_stream_data + g_stream_len), .src = (data), .bytes = (len));
        g_stream_len += len;
    }
    g_stream_fin = fin;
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
    g_hs_done = EMBED_FALSE;
    g_stream_len = 0;
    g_stream_id = 0;
    g_stream_fin = EMBED_FALSE;
}

// The bits that own_scid changes in the first octet of the parameter.
static embed_u8 g_scid_fault;

// Put the Source Connection ID of the client into its parameters, as RFC 9000 sec 7.3 tells.
static void own_scid(QuicTransportParams *tp, embed_u8 len)
{
    tp->has_initial_scid = EMBED_TRUE;
    tp->initial_scid_len = len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tp->initial_scid, .src = CLIENT_SCID, .bytes = len);
    tp->initial_scid[0] ^= g_scid_fault;
}

static embed_word build_client_hello(embed_u8 *out, const embed_u8 client_pub[32], const embed_u8 *tp,
                                     embed_word tp_len)
{
    embed_word p = 0;
    out[p++] = TLS_HS_CLIENT_HELLO;
    embed_word hs_len_at = p;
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
    embed_word ext_at = p;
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
    embed_u16 el = (embed_u16)(p - ext_at - 2);
    out[ext_at] = (embed_u8)(el >> 8);
    out[ext_at + 1] = (embed_u8)el;
    embed_u32 hl = (embed_u32)(p - hs_len_at - 3);
    out[hs_len_at] = (embed_u8)(hl >> 16);
    out[hs_len_at + 1] = (embed_u8)(hl >> 8);
    out[hs_len_at + 2] = (embed_u8)hl;
    return p;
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
    embed_u64 length = (embed_u64)pn_len + frame_len + 16;
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, out + p, cap - p, length);
    p += quic_varint_n;
    embed_word pn_off = p;
    wr_pn(out + p, pn, pn_len);
    p += pn_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + p), .src = (frames), .bytes = (frame_len));
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, out, cap, pn_off, pn_len, pn, frame_len, keys, EMBED_TRUE);
    return quic_crypto_n;
}

// The Key Phase bit of the packets of the client, and the bit of the last packet that open_short took.
static embed_u8 g_phase;
static embed_u8 g_phase_seen;

static embed_word build_short(embed_u8 *out, embed_word cap, const embed_u8 *dcid, embed_u8 dcl, embed_u64 pn,
                              QuicPacketKeys *keys, const embed_u8 *frames, embed_word frame_len)
{
    embed_u8 quic_packet_u8 = QuicPacket.pn_length(quic_packet_work, pn, -1);
    embed_u8 pn_len = quic_packet_u8;
    out[0] = (embed_u8)(0x40 | (g_phase << 2) | (pn_len - 1));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + 1), .src = (dcid), .bytes = (dcl));
    embed_word pn_off = 1 + dcl;
    wr_pn(out + pn_off, pn, pn_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out + pn_off + pn_len), .src = (frames), .bytes = (frame_len));
    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(quic_crypto_work, out, cap, pn_off, pn_len, pn, frame_len, keys, EMBED_FALSE);
    return quic_crypto_n;
}

static embed_word open_long(const embed_u8 *dg, embed_word len, QuicPacketKeys *keys, embed_u8 *plain,
                            embed_word *wire_len, embed_u8 *type_out)
{
    QuicLongHeader h;
    embed_bool quic_packet_ok = QuicPacket.parse_long_header(quic_packet_work, dg, len, &h);
    TEST_ASSERT_TRUE(quic_packet_ok);
    *type_out = h.type;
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
    *wire_len = off + (embed_word)length;
    static embed_u8 work[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (work), .src = (dg), .bytes = (*wire_len));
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
    g_phase_seen = (embed_u8)((work[0] >> 2) & 1u);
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

static embed_bool has_frame(const embed_u8 *p, embed_word len, embed_u64 want)
{
    embed_word off = 0;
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
        if (f.type == want)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static void make_cfg(QuicTlsConfig *cfg)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*cfg)));
    cfg->cert_der = CERT;
    cfg->cert_len = EMBED_SIZEOF(CERT);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cfg->ed25519_seed), .src = (SERVER_SEED), .bytes = (32));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cfg->ephemeral_priv), .src = (SERVER_PRIV), .bytes = (32));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cfg->random), .src = (SERVER_RANDOM), .bytes = (32));
    QuicTp.defaults(quic_tp_work, &cfg->params);
    cfg->params.initial_max_data = 1048576;
    cfg->params.initial_max_sd_bidi_remote = 262144;
    cfg->params.initial_max_sd_uni = 1024;
    cfg->params.initial_max_streams_bidi = 8;
}

static void complete_handshake(QuicConnCtx *qc, QuicConnCallbacks *cb, QuicInitialSecrets *init,
                               QuicPacketKeys *ap_client, QuicPacketKeys *ap_server, embed_u8 peer_scid_len);

// The streams that the engine reported as closed.
static embed_u64 g_closed_id;
static embed_word g_closed_count;

static void on_stream_end(void *, embed_u8 *, embed_u64 id)
{
    g_closed_id = id;
    g_closed_count++;
}

// The keys of the 1-RTT packets of the connection under test, and their secrets.
static QuicPacketKeys g_apc, g_aps;
static embed_u8 g_client_secret[32], g_server_secret[32];

// Complete a handshake on g_qc with every callback set.
static void open_app()
{
    fill();
    g_closed_id = 0xFFFFFFFFFFFFFFFFull;
    g_closed_count = 0;
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL, on_stream_end};
    QuicInitialSecrets init;
    complete_handshake(&g_qc, &cb, &init, &g_apc, &g_aps, EMBED_SIZEOF(CLIENT_SCID));
    TEST_ASSERT_TRUE(g_qc.established);
}

// Give the engine one 1-RTT packet of the client. The PADDING frames make it long enough for the header protection.
static void recv_app(embed_u64 pn, const embed_u8 *frames, embed_word len)
{
    static embed_u8 padded[1200];
    static embed_u8 dg[1300];
    const embed_word total = len < 20u ? 20u : len;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = padded, .val = 0, .bytes = EMBED_SIZEOF(padded));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = padded, .src = frames, .bytes = len);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.len =
        build_short(dg, EMBED_SIZEOF(dg), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), pn, &g_apc, padded, total);
    QuicConnV.recv_args.datagram = dg;
    QuicConn.recv(g_qc_ctx);
}

// Give the engine one STREAM frame in a packet of its own.
static void recv_stream(embed_u64 pn, embed_u64 id, embed_u64 offset, const char *text, embed_word len, embed_bool fin)
{
    embed_u8 fr[128];
    const embed_word fl =
        QuicFrame.build_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), id, offset, (const embed_u8 *)text, len, fin);
    TEST_ASSERT_TRUE(fl > 0);
    recv_app(pn, fr, fl);
}

// Acknowledge the packets @p largest - @p run to @p largest.
static void recv_ack(embed_u64 pn, embed_u64 largest, embed_u64 run)
{
    embed_u8 fr[32];
    const embed_word fl = QuicFrame.build_ack(quic_frame_work, fr, EMBED_SIZEOF(fr), largest, 0, run);
    recv_app(pn, fr, fl);
}

// The plaintext of the last packet that send_app took.
static embed_u8 g_plain[PROTOCORE_QUIC_MAX_DATAGRAM];
static embed_word g_plain_len;

// Take one datagram from the engine and open it. Returns its length.
static embed_word send_app()
{
    static embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    const embed_word n = QuicConnV.n;
    g_plain_len = 0;
    if (n > 0)
    {
        TEST_ASSERT_FALSE(QuicPacket.is_long_header(quic_packet_work, out[0]));
        g_plain_len = open_short(out, n, EMBED_SIZEOF(CLIENT_SCID), &g_aps, g_plain);
        TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, g_plain_len);
    }
    return n;
}

// Find a frame in the packet of send_app. A STREAM frame matches with any of its flags.
static embed_bool sent_frame(embed_u64 want, QuicFrameHeader *f)
{
    embed_word off = 0;
    while (off < g_plain_len)
    {
        const embed_word n = QuicFrame.parse(quic_frame_work, g_plain + off, g_plain_len - off, f);
        TEST_ASSERT_TRUE(n > 0);
        off += n;
        if (f->type == want || (want == QUIC_FT_STREAM && f->type >= QUIC_FT_STREAM && f->type <= QUIC_FT_STREAM + 7))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static embed_word queue_stream(embed_u64 id, const char *text, embed_word len, embed_bool fin)
{
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = id;
    QuicConnV.stream_send_args.data = (const embed_u8 *)text;
    QuicConnV.stream_send_args.len = len;
    QuicConnV.stream_send_args.fin = fin;
    QuicConn.stream_send(g_qc_ctx);
    return QuicConnV.n;
}

static QuicStream *entry_of(embed_u64 id)
{
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (g_qc.streams[i].id == id)
        {
            return &g_qc.streams[i];
        }
    }
    return EMBED_NULL;
}

static void assert_refused(embed_u64 error)
{
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_HEX64(error, g_qc.close_error);
}

void test_full_handshake_and_stream()
{
    fill();
    QuicTlsConfig cfg;
    make_cfg(&cfg);
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    QuicConnV.cb = cb;
    QuicConn.init(g_qc_ctx);

    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, EMBED_SIZEOF(CLIENT_SCID));
    ctp.initial_max_data = 524288;
    ctp.initial_max_sd_bidi_local = 131072;
    ctp.initial_max_sd_uni = 1024;
    embed_u8 ctp_enc[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctp_enc, EMBED_SIZEOF(ctp_enc));
    embed_word ctp_len = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    embed_u8 ch[512];
    embed_word ch_len = build_client_hello(ch, client_pub, ctp_enc, ctp_len);

    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, ch, ch_len);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1100 - fl));
    fl = 1100;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);

    embed_u8 sdg[1500];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    embed_word sl = QuicConnV.n;
    TEST_ASSERT_TRUE(sl > 0);

    embed_u8 plain[2048], sh[512], hsflight[1024];
    embed_word wire = 0;
    embed_u8 type = 0;
    embed_word pt = open_long(sdg, sl, &init.server, plain, &wire, &type);
    TEST_ASSERT_EQUAL_UINT8(QUIC_LP_INITIAL, type);
    embed_word sh_len = extract_crypto(plain, pt, sh);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_SERVER_HELLO, sh[0]);

    embed_u8 server_pub[32], ecdhe[32];
    x25519.public_key(tw, SERVER_PRIV, server_pub);
    (void)x25519.shared(tw, CLIENT_PRIV, server_pub, ecdhe);
    embed_u8 *t;
    embed_u8 ch_sh[32], ch_sf[32];
    t = tw_t;
    sha256.begin(t);
    sha256.take(t, ch, ch_len);
    sha256.take(t, sh, sh_len);
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sh, .at = sha256.finish(t),
                   .size = (embed_word)IDEMIP_SHA256_LEN);
    }
    Tls13KeySchedule cks;
    static embed_u8 ks_store_340[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_340;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = ch_sh;
    Tls13Ks.handshake(EMBED_NULL);
    QuicPacketKeys hs_server_keys, hs_client_keys;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_HS, &hs_server_keys);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_HS, &hs_client_keys);

    embed_word hswire = 0;
    embed_u8 hstype = 0;
    embed_word hpt = open_long(sdg + wire, sl - wire, &hs_server_keys, plain, &hswire, &hstype);
    TEST_ASSERT_EQUAL_UINT8(QUIC_LP_HANDSHAKE, hstype);
    embed_word hsflen = extract_crypto(plain, hpt, hsflight);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_ENCRYPTED_EXTENSIONS, hsflight[0]);

    sha256.take(t, hsflight, hsflen);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sf, .at = sha256.finish(t), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = ch_sf;
    Tls13Ks.master(EMBED_NULL);
    QuicPacketKeys ap_server_keys, ap_client_keys;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_AP, &ap_server_keys);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_AP, &ap_client_keys);

    assert_ctx_match(g_qc.tls.hs_server.gcm, hs_server_keys.gcm);
    assert_ctx_match(g_qc.tls.ap_server.gcm, ap_server_keys.gcm);

    embed_u8 ifr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, ifr, EMBED_SIZEOF(ifr), 0, 0, 0);
    embed_word ifl = quic_frame_n;
    embed_u8 idg[256];
    embed_word idl = build_long(idg, EMBED_SIZEOF(idg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                EMBED_SIZEOF(CLIENT_SCID), 1, &init.client, ifr, ifl);

    embed_u8 cfin[36] = {TLS_HS_FINISHED, 0x00, 0x00, 0x20};
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.finished_args.base_secret = cks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = ch_sf;
    Tls13KsV.finished_args.out = cfin + 4;
    Tls13Ks.finished_mac(EMBED_NULL);
    embed_u8 hfr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, hfr, EMBED_SIZEOF(hfr), 0, 0, 0);
    embed_word hfl = quic_frame_n;
    quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, hfr + hfl, EMBED_SIZEOF(hfr) - hfl, 0, cfin, EMBED_SIZEOF(cfin));
    hfl += quic_frame_n;
    embed_word hdl = build_long(idg + idl, EMBED_SIZEOF(idg) - idl, QUIC_LP_HANDSHAKE, ODCID, EMBED_SIZEOF(ODCID),
                                CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 0, &hs_client_keys, hfr, hfl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = idg;
    QuicConnV.recv_args.len = idl + hdl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);

    QuicConn.is_established(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.established);
    TEST_ASSERT_TRUE(g_hs_done);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    sl = QuicConnV.n;
    TEST_ASSERT_TRUE(sl > 0);
    embed_bool saw_hs_done = EMBED_FALSE;
    embed_word off = 0;
    while (off < sl)
    {
        embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, sdg[off]);
        if (quic_packet_ok)
        {
            embed_word w = 0;
            embed_u8 tp2 = 0;
            open_long(sdg + off, sl - off, &hs_server_keys, plain, &w, &tp2);
            off += w;
        }
        else
        {
            embed_word p2 = open_short(sdg + off, sl - off, EMBED_SIZEOF(SERVER_SCID), &ap_server_keys, plain);
            TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, p2);
            if (has_frame(plain, p2, QUIC_FT_HANDSHAKE_DONE))
            {
                saw_hs_done = EMBED_TRUE;
            }
            break;
        }
    }
    TEST_ASSERT_TRUE(saw_hs_done);

    embed_u8 sfr[64];
    quic_frame_n =
        QuicFrame.build_stream(quic_frame_work, sfr, EMBED_SIZEOF(sfr), 0, 0, (const embed_u8 *)"GET", 3, EMBED_TRUE);
    embed_word sfl = quic_frame_n;
    embed_u8 s1[256];
    embed_word s1l =
        build_short(s1, EMBED_SIZEOF(s1), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 0, &ap_client_keys, sfr, sfl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = s1;
    QuicConnV.recv_args.len = s1l;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT64(0, g_stream_id);
    TEST_ASSERT_EQUAL_UINT(3, g_stream_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("GET", g_stream_data, 3);
    TEST_ASSERT_TRUE(g_stream_fin);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"OK";
    QuicConnV.stream_send_args.len = 2;
    QuicConnV.stream_send_args.fin = EMBED_TRUE;
    QuicConn.stream_send(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    sl = QuicConnV.n;
    TEST_ASSERT_TRUE(sl > 0);

    off = 0;
    embed_bool got_resp = EMBED_FALSE;
    while (off < sl)
    {
        embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, sdg[off]);
        if (quic_packet_ok)
        {
            embed_word w = 0;
            embed_u8 tp2 = 0;
            open_long(sdg + off, sl - off, &hs_server_keys, plain, &w, &tp2);
            off += w;
            continue;
        }
        embed_word p2 = open_short(sdg + off, sl - off, EMBED_SIZEOF(SERVER_SCID), &ap_server_keys, plain);
        TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, p2);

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
            if (f.type >= QUIC_FT_STREAM && f.type <= QUIC_FT_STREAM + 7)
            {
                TEST_ASSERT_EQUAL_UINT(2, (embed_word)f.stream.length);
                TEST_ASSERT_EQUAL_UINT8_ARRAY("OK", f.stream.data, 2);
                got_resp = EMBED_TRUE;
            }
        }
        break;
    }
    TEST_ASSERT_TRUE(got_resp);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 5000;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 5000 + PROTOCORE_QUIC_PTO_MS + 1;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    sl = QuicConnV.n;
    TEST_ASSERT_TRUE(sl > 0);
    embed_bool resent = EMBED_FALSE;
    off = 0;
    while (off < sl)
    {
        embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, sdg[off]);
        if (quic_packet_ok)
        {
            embed_word w = 0;
            embed_u8 tp2 = 0;
            open_long(sdg + off, sl - off, &hs_server_keys, plain, &w, &tp2);
            off += w;
            continue;
        }
        embed_word p2 = open_short(sdg + off, sl - off, EMBED_SIZEOF(SERVER_SCID), &ap_server_keys, plain);
        TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, p2);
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
            if (f.type >= QUIC_FT_STREAM && f.type <= QUIC_FT_STREAM + 7 && f.stream.id == 0 && f.stream.length == 2 &&
                ((int)protocore_octets_eq(f.stream.data, "OK", 2)))
            {
                resent = EMBED_TRUE;
            }
        }
        break;
    }
    TEST_ASSERT_TRUE(resent);
}

void test_pto_retransmits_flight()
{
    fill();
    QuicTlsConfig cfg;
    make_cfg(&cfg);
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    QuicConnV.cb = cb;
    QuicConn.init(g_qc_ctx);

    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, EMBED_SIZEOF(CLIENT_SCID));
    embed_u8 ctp_enc[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctp_enc, EMBED_SIZEOF(ctp_enc));
    embed_word ctp_len = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    embed_u8 ch[512];
    embed_word ch_len = build_client_hello(ch, client_pub, ctp_enc, ctp_len);
    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, ch, ch_len);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1100 - fl));
    fl = 1100;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);

    embed_u8 sdg[1500];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000 + PROTOCORE_QUIC_PTO_MS + 1;
    QuicConn.on_timeout(g_qc_ctx);
    embed_u8 sdg2[1500];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg2;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg2);
    QuicConn.send(g_qc_ctx);
    embed_word sl2 = QuicConnV.n;
    TEST_ASSERT_TRUE(sl2 > 0);
    embed_u8 plain[2048], sh[512];
    embed_word wire = 0;
    embed_u8 type = 0;
    embed_word pt = open_long(sdg2, sl2, &init.server, plain, &wire, &type);
    TEST_ASSERT_EQUAL_UINT8(QUIC_LP_INITIAL, type);
    embed_word sh_len = extract_crypto(plain, pt, sh);
    TEST_ASSERT_TRUE(sh_len > 0);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_SERVER_HELLO, sh[0]);

    g_qc.space[QUIC_ENC_INITIAL].discarded = EMBED_TRUE;
    (void)pn_lose(&g_qc.space[QUIC_ENC_HANDSHAKE].tx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000 + 10 * PROTOCORE_QUIC_PTO_MS;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_FALSE(g_qc.pto_armed);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg2;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg2);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

static void feed_client_initial(QuicConnCtx *qc, QuicConnCallbacks *cb, QuicInitialSecrets *init, embed_u8 *ch,
                                embed_word *ch_len)
{
    QuicTlsConfig cfg;
    make_cfg(&cfg);
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    if (cb)
    {
        QuicConnV.cb = *cb;
    }
    else
    {
        QuicConnV.cb.on_stream_data = EMBED_NULL;
        QuicConnV.cb.on_handshake_done = EMBED_NULL;
        QuicConnV.cb.on_stream_closed = EMBED_NULL;
        QuicConnV.cb.app = EMBED_NULL;
    }
    QuicConn.init(QUIC_SPAN(qc));
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), init);
    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, EMBED_SIZEOF(CLIENT_SCID));
    embed_u8 ctp_enc[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctp_enc, EMBED_SIZEOF(ctp_enc));
    embed_word ctp_len = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    *ch_len = build_client_hello(ch, client_pub, ctp_enc, ctp_len);
    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, ch, *ch_len);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1100 - fl));
    fl = 1100;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init->client, frames, fl);
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(QUIC_SPAN(qc));
    TEST_ASSERT_TRUE(QuicConnV.ok);
}

void test_connection_close_api()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = QUIC_ERR_NO_ERROR;
    QuicConn.close(g_qc_ctx);
    embed_u8 cdg[512];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = cdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(cdg);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = cdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(cdg);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_connection_close_on_malformed_frame()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);

    embed_u8 sdg[1500];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    embed_word sl = QuicConnV.n;
    TEST_ASSERT_TRUE(sl > 0);
    embed_u8 plain[2048], sh[512];
    embed_word wire = 0;
    embed_u8 type = 0;
    embed_word pt = open_long(sdg, sl, &init.server, plain, &wire, &type);
    embed_word sh_len = extract_crypto(plain, pt, sh);
    embed_u8 server_pub[32], ecdhe[32];
    x25519.public_key(tw, SERVER_PRIV, server_pub);
    (void)x25519.shared(tw, CLIENT_PRIV, server_pub, ecdhe);
    embed_u8 *tctx;
    embed_u8 ch_sh[32];
    tctx = tw_tctx;
    sha256.begin(tctx);
    sha256.take(tctx, ch, ch_len);
    sha256.take(tctx, sh, sh_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sh, .at = sha256.finish(tctx),
               .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KeySchedule cks;
    static embed_u8 ks_store_652[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_652;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = ch_sh;
    Tls13Ks.handshake(EMBED_NULL);
    QuicPacketKeys hs_server_keys, hs_client_keys;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_HS, &hs_server_keys);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_HS, &hs_client_keys);

    embed_u8 bad[4] = {QUIC_FT_CRYPTO, 0x00, 0x7f, 0xff};
    embed_u8 bdg[256];
    embed_word bl = build_long(bdg, EMBED_SIZEOF(bdg), QUIC_LP_HANDSHAKE, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &hs_client_keys, bad, EMBED_SIZEOF(bad));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = bdg;
    QuicConnV.recv_args.len = bl;
    QuicConn.recv(g_qc_ctx);

    embed_u8 cdg[512];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = cdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(cdg);
    QuicConn.send(g_qc_ctx);
    embed_word cl = QuicConnV.n;
    TEST_ASSERT_TRUE(cl > 0);
    embed_word cw = 0;
    embed_u8 ctype = 0;
    embed_word cpt = open_long(cdg, cl, &hs_server_keys, plain, &cw, &ctype);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, cpt);
    embed_bool saw = EMBED_FALSE;
    embed_word fo = 0;
    while (fo < cpt)
    {
        if (plain[fo] == QUIC_FT_PADDING)
        {
            fo++;
            continue;
        }
        QuicFrameHeader f;
        embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, plain + fo, cpt - fo, &f);
        embed_word n = quic_frame_n;
        if (!n)
        {
            break;
        }
        fo += n;
        if (f.type == QUIC_FT_CONNECTION_CLOSE)
        {
            saw = EMBED_TRUE;
            TEST_ASSERT_EQUAL_UINT64(QUIC_ERR_FRAME_ENCODING, f.close.error_code);
        }
    }
    TEST_ASSERT_TRUE(saw);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = cdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(cdg);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

static void init_conn(QuicConnCtx *qc, QuicConnCallbacks *cb)
{
    QuicTlsConfig cfg;
    make_cfg(&cfg);
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    if (cb)
    {
        QuicConnV.cb = *cb;
    }
    else
    {
        QuicConnV.cb.on_stream_data = EMBED_NULL;
        QuicConnV.cb.on_handshake_done = EMBED_NULL;
        QuicConnV.cb.on_stream_closed = EMBED_NULL;
        QuicConnV.cb.app = EMBED_NULL;
    }
    QuicConn.init(QUIC_SPAN(qc));
}

void test_quic_recv_connection_close()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    embed_u8 fr[32];
    embed_word quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, fr, EMBED_SIZEOF(fr), EMBED_FALSE,
                                                               QUIC_ERR_NO_ERROR, 0, EMBED_NULL, 0);
    embed_word fl = quic_frame_n;
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_recv_ping_and_max_data()
{
    open_app();
    embed_u8 fr[16];
    embed_word fl = QuicFrame.build_ping(quic_frame_work, fr, EMBED_SIZEOF(fr));
    fl += QuicFrame.build_max_data(quic_frame_work, fr + fl, EMBED_SIZEOF(fr) - fl, 1000000);
    recv_app(0, fr, fl);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(1000000, g_qc.tx_limit);

    // A limit does not go down (RFC 9000 sec 4.1).
    fl = QuicFrame.build_max_data(quic_frame_work, fr, EMBED_SIZEOF(fr), 5);
    recv_app(1, fr, fl);
    TEST_ASSERT_EQUAL_UINT64(1000000, g_qc.tx_limit);
}

void test_quic_recv_bad_version()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[8] = {QUIC_FT_PING};
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, 1);
    dg[1] = dg[2] = dg[3] = dg[4] = 0xAA;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_recv_unsupported_long_type()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[8] = {QUIC_FT_PING};
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_0RTT, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, 1);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_recv_short_before_app_keys()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[8] = {QUIC_FT_PING};
    embed_u8 dg[256];
    embed_word dl = build_short(dg, EMBED_SIZEOF(dg), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 0, &init.client, fr, 1);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_recv_short_too_short()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    embed_u8 dg[1] = {0x40};
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = EMBED_SIZEOF(dg);
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_recv_unprotect_failure()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[8] = {QUIC_FT_PING};
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, 1);
    dg[dl - 1] ^= 0xFF;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
    QuicConn.is_established(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.established);
}

void test_quic_recv_truncated_long_header()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    embed_u8 dg[4] = {0xC0, 0x00, 0x00, 0x00};
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = EMBED_SIZEOF(dg);
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_send_amplification_limited()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    embed_u8 out[256];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_quic_crypto_out_of_order_and_dup()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 data[4] = {0x01, 0x00, 0x00, 0xFF};
    embed_u8 fr[32], dg[256];

    embed_word quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), 100, data, EMBED_SIZEOF(data));
    embed_word fl = quic_frame_n;
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);

    quic_frame_n = QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, data, EMBED_SIZEOF(data));
    fl = quic_frame_n;
    dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                    EMBED_SIZEOF(CLIENT_SCID), 1, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    embed_u8 dg2[256];
    embed_word dl2 = build_long(dg2, EMBED_SIZEOF(dg2), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                EMBED_SIZEOF(CLIENT_SCID), 2, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg2;
    QuicConnV.recv_args.len = dl2;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
}

void test_quic_timeout_when_closed()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[32];
    embed_word quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, fr, EMBED_SIZEOF(fr), EMBED_FALSE,
                                                               QUIC_ERR_NO_ERROR, 0, EMBED_NULL, 0);
    embed_word fl = quic_frame_n;
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
}

void test_quic_stream_send_table_full()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    for (int i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.stream_send_args.stream_id = (embed_u64)(i * 4);
        QuicConnV.stream_send_args.data = (const embed_u8 *)"hi";
        QuicConnV.stream_send_args.len = 2;
        QuicConnV.stream_send_args.fin = EMBED_FALSE;
        QuicConn.stream_send(g_qc_ctx);
        TEST_ASSERT_EQUAL_UINT(2, QuicConnV.n);
    }
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 999;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"x";
    QuicConnV.stream_send_args.len = 1;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_quic_recv_malformed_initial_headers()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    embed_u8 dg[1500];

    embed_word quic_packet_n =
        QuicPacket.build_long_header(quic_packet_work, dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, QUIC_VERSION_1, ODCID,
                                     EMBED_SIZEOF(ODCID), CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 1);
    embed_word hn = quic_packet_n;
    dg[hn] = 0xC0;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = hn + 1;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);

    dg[hn] = 0x40;
    dg[hn + 1] = 0xFF;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = hn + 2;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);

    dg[hn] = 0x00;
    dg[hn + 1] = 0xC0;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = hn + 2;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);

    dg[hn] = 0x00;
    dg[hn + 1] = 0x44;
    dg[hn + 2] = 0x00;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = hn + 8;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);

    dg[hn] = 0x00;
    embed_word quic_varint_n = QuicVarint.encode(quic_varint_work, dg + hn + 1, EMBED_SIZEOF(dg) - hn - 1, 1400);
    embed_word c = quic_varint_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (dg + hn + 1 + c), .val = (embed_u8)(0), .bytes = (1450 - (hn + 1 + c)));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = 1450;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_recv_handshake_done_frame()
{
    // Only a server sends HANDSHAKE_DONE and NEW_TOKEN (RFC 9000 sec 19.7, 19.20).
    open_app();
    const embed_u8 done[1] = {QUIC_FT_HANDSHAKE_DONE};
    recv_app(0, done, EMBED_SIZEOF(done));
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);

    open_app();
    const embed_u8 token[3] = {QUIC_FT_NEW_TOKEN, 0x01, 0xAA};
    recv_app(0, token, EMBED_SIZEOF(token));
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
}

void test_quic_conn_app_frame_in_initial()
{
    // Sec 12.4: a STREAM frame in an Initial packet does not reach the application.
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[32], dg[256];
    const embed_word fl =
        QuicFrame.build_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0, (const embed_u8 *)"GET", 3, EMBED_TRUE);
    const embed_word dl =
        build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
    TEST_ASSERT_FALSE(g_stream_fin);
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
}

void test_quic_conn_stream_frames()
{
    open_app();

    // Data after a gap does not go to the application, and its packet gets no ACK.
    recv_stream(0, 0, 100, "abcd", 4, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
    TEST_ASSERT_EQUAL_HEX64(0, g_qc.space[QUIC_ENC_APP].rx.seen);
    TEST_ASSERT_EQUAL_UINT(0, send_app());

    // A FIN with no data ends the stream.
    recv_stream(1, 4, 0, "", 0, EMBED_TRUE);
    TEST_ASSERT_TRUE(g_stream_fin);
    TEST_ASSERT_EQUAL_UINT64(4, g_stream_id);
    TEST_ASSERT_FALSE(g_qc.close_queued);

    // A stream past the limit closes the connection (RFC 9000 sec 4.6).
    recv_stream(2, g_qc.bidi.limit * 4u, 0, "x", 1, EMBED_FALSE);
    assert_refused(QUIC_ERR_STREAM_LIMIT);
}

void test_quic_conn_crypto_window_clamp()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 dg[1500];
    embed_u8 chunk[1200];
    chunk[0] = 0x01;
    chunk[1] = 0x00;
    chunk[2] = 0xFF;
    chunk[3] = 0xFF;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (chunk + 4), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(chunk) - 4));
    embed_u8 fr[1300];
    embed_word quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, chunk, EMBED_SIZEOF(chunk));
    embed_word fl = quic_frame_n;
    embed_word dl =
        build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
    quic_frame_n = QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), 1200, chunk, EMBED_SIZEOF(chunk));
    fl = quic_frame_n;
    dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 1, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    // RFC 9000 sec 7.5: the data does not fit in the window.
    assert_refused(PROTOCORE_QUIC_ERR_CRYPTO_FULL);
}

void test_quic_conn_crypto_error_close()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 bad_ch[6] = {0x01, 0x00, 0x00, 0x02, 0x03, 0x03};
    embed_u8 fr[32];
    embed_word quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, bad_ch, EMBED_SIZEOF(bad_ch));
    embed_word fl = quic_frame_n;
    embed_u8 dg[256];
    embed_word dl =
        build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = 0;
    QuicConn.close(g_qc_ctx);
    embed_u8 out[256];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
}

void test_quic_conn_no_keys_build()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[32] = {QUIC_FT_PING};
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 0, &init.client, fr,
                               EMBED_SIZEOF(fr));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    embed_u8 out[256];

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    (void)QuicConnV.n;
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}

void test_quic_conn_pto_not_yet()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);
    embed_u8 out[2048];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 0;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}

void test_quic_conn_send_tiny_cap()
{
    for (embed_word cap = 1; cap <= 40; cap++)
    {
        fill();
        QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
        QuicInitialSecrets init;
        embed_u8 ch[512];
        embed_word ch_len = 0;
        feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);
        embed_u8 out[64];
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.send_args.out = out;
        QuicConnV.send_args.cap = cap;
        QuicConn.send(g_qc_ctx);
        (void)QuicConnV.n;
    }
}

static void complete_handshake(QuicConnCtx *qc, QuicConnCallbacks *cb, QuicInitialSecrets *init,
                               QuicPacketKeys *ap_client, QuicPacketKeys *ap_server, embed_u8 peer_scid_len)
{
    QuicTlsConfig cfg;
    make_cfg(&cfg);
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(peer_scid_len);
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    if (cb)
    {
        QuicConnV.cb = *cb;
    }
    else
    {
        QuicConnV.cb.on_stream_data = EMBED_NULL;
        QuicConnV.cb.on_handshake_done = EMBED_NULL;
        QuicConnV.cb.on_stream_closed = EMBED_NULL;
        QuicConnV.cb.app = EMBED_NULL;
    }
    QuicConn.init(QUIC_SPAN(qc));
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), init);

    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, peer_scid_len);
    ctp.initial_max_data = 524288;
    ctp.initial_max_sd_bidi_local = 131072;
    ctp.initial_max_sd_uni = 1024;
    embed_u8 ctp_enc[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctp_enc, EMBED_SIZEOF(ctp_enc));
    embed_word ctp_len = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    embed_u8 ch[512];
    embed_word ch_len = build_client_hello(ch, client_pub, ctp_enc, ctp_len);
    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, ch, ch_len);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1100 - fl));
    fl = 1100;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init->client, frames, fl);
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(QUIC_SPAN(qc));

    embed_u8 sdg[1500];
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(QUIC_SPAN(qc));
    embed_word sl = QuicConnV.n;
    embed_u8 plain[2048], sh[512], hsflight[1024];
    embed_word wire = 0;
    embed_u8 type = 0;
    embed_word pt = open_long(sdg, sl, &init->server, plain, &wire, &type);
    embed_word sh_len = extract_crypto(plain, pt, sh);

    embed_u8 server_pub[32], ecdhe[32];
    x25519.public_key(tw, SERVER_PRIV, server_pub);
    (void)x25519.shared(tw, CLIENT_PRIV, server_pub, ecdhe);
    embed_u8 *t;
    embed_u8 ch_sh[32], ch_sf[32];
    t = tw_t;
    sha256.begin(t);
    sha256.take(t, ch, ch_len);
    sha256.take(t, sh, sh_len);
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sh, .at = sha256.finish(t),
                   .size = (embed_word)IDEMIP_SHA256_LEN);
    }
    Tls13KeySchedule cks;
    static embed_u8 ks_store_1181[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &TLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_1181;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = EMBED_SIZEOF(ecdhe);
    Tls13KsV.step.ch_sh_hash = ch_sh;
    Tls13Ks.handshake(EMBED_NULL);
    QuicPacketKeys hs_server_keys, hs_client_keys;
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_HS, &hs_server_keys);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_HS, &hs_client_keys);
    embed_word hswire = 0;
    embed_u8 hstype = 0;
    embed_word hpt = open_long(sdg + wire, sl - wire, &hs_server_keys, plain, &hswire, &hstype);
    embed_word hsflen = extract_crypto(plain, hpt, hsflight);
    sha256.take(t, hsflight, hsflen);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch_sf, .at = sha256.finish(t), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = ch_sf;
    Tls13Ks.master(EMBED_NULL);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_CLIENT_AP, ap_client);
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, cks.s + TLS13_KS_SERVER_AP, ap_server);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_client_secret, .src = cks.s + TLS13_KS_CLIENT_AP, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_server_secret, .src = cks.s + TLS13_KS_SERVER_AP, .bytes = 32u);
    g_phase = 0u;

    embed_u8 ifr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, ifr, EMBED_SIZEOF(ifr), 0, 0, 0);
    embed_word ifl = quic_frame_n;
    embed_u8 idg[256];
    embed_word idl = build_long(idg, EMBED_SIZEOF(idg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                EMBED_SIZEOF(CLIENT_SCID), 1, &init->client, ifr, ifl);
    embed_u8 cfin[36] = {TLS_HS_FINISHED, 0x00, 0x00, 0x20};
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.finished_args.base_secret = cks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = ch_sf;
    Tls13KsV.finished_args.out = cfin + 4;
    Tls13Ks.finished_mac(EMBED_NULL);
    embed_u8 hfr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, hfr, EMBED_SIZEOF(hfr), 0, 0, 0);
    embed_word hfl = quic_frame_n;
    quic_frame_n =
        QuicFrame.build_crypto(quic_frame_work, hfr + hfl, EMBED_SIZEOF(hfr) - hfl, 0, cfin, EMBED_SIZEOF(cfin));
    hfl += quic_frame_n;
    embed_word hdl = build_long(idg + idl, EMBED_SIZEOF(idg) - idl, QUIC_LP_HANDSHAKE, ODCID, EMBED_SIZEOF(ODCID),
                                CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 0, &hs_client_keys, hfr, hfl);
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.recv_args.datagram = idg;
    QuicConnV.recv_args.len = idl + hdl;
    QuicConn.recv(QUIC_SPAN(qc));
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(QUIC_SPAN(qc));
}

void test_quic_conn_stream_nothing_to_send()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));
    embed_u8 out[512];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"OK";
    QuicConnV.stream_send_args.len = 2;
    QuicConnV.stream_send_args.fin = EMBED_TRUE;
    QuicConn.stream_send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(2, QuicConnV.n);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}

void test_quic_conn_short_header_tiny_cap()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"DATA";
    QuicConnV.stream_send_args.len = 4;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(g_qc_ctx);
    embed_u8 out[8];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = 4;
    QuicConn.send(g_qc_ctx);
    (void)QuicConnV.n;
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}

void test_quic_conn_late_initial_has_no_effect()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));

    embed_u8 bad[20] = {0x06, 0x00, 0x44, 0x00};
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 5, &init.client, bad, EMBED_SIZEOF(bad));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    embed_u8 out[256];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    // RFC 9001 sec 4.9.1: the Initial keys have no use after a Handshake packet. Thus the packet has no effect.
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}

void test_quic_conn_null_callbacks()
{
    fill();
    QuicTlsConfig cfg;
    make_cfg(&cfg);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    QuicConnV.cb.on_stream_data = EMBED_NULL; // this connection has no hooks
    QuicConnV.cb.on_handshake_done = EMBED_NULL;
    QuicConnV.cb.app = EMBED_NULL;
    QuicConn.init(g_qc_ctx);
    TEST_ASSERT_NULL(g_qc.cb.on_stream_data);
    TEST_ASSERT_NULL(g_qc.cb.on_handshake_done);

    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    embed_u8 d[3] = {1, 2, 3};
    embed_u8 fr[64];
    embed_word quic_frame_n = QuicFrame.build_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0, d, 3, EMBED_FALSE);
    embed_word fl = quic_frame_n;
    quic_frame_n = QuicFrame.build_stream(quic_frame_work, fr + fl, EMBED_SIZEOF(fr) - fl, 0, 3, d, 0, EMBED_TRUE);
    fl += quic_frame_n;
    embed_u8 dg[256];
    embed_word dl =
        build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);

    QuicPacketKeys apc, aps;
    QuicInitialSecrets init2;
    complete_handshake(&g_qc2, EMBED_NULL, &init2, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));
    QuicConn.is_established(g_qc2_ctx);
    TEST_ASSERT_TRUE(QuicConnV.established);
    TEST_ASSERT_FALSE(g_hs_done);
}

void test_quic_conn_stream_duplicate_and_stale_fin()
{
    open_app();
    recv_stream(0, 0, 0, "abcd", 4, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(4, g_stream_len);

    // The same bytes in a new packet.
    recv_stream(1, 0, 0, "abcd", 4, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(4, g_stream_len);

    // The same packet number again.
    recv_stream(1, 0, 4, "ef", 2, EMBED_FALSE);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT(4, g_stream_len);

    // A frame that has old bytes and new bytes gives only the new ones.
    recv_stream(2, 0, 2, "cdef", 4, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(6, g_stream_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("abcdef", g_stream_data, 6);

    recv_stream(3, 0, 6, "", 0, EMBED_TRUE);
    TEST_ASSERT_TRUE(g_stream_fin);
    g_stream_fin = EMBED_FALSE;
    recv_stream(4, 0, 6, "", 0, EMBED_TRUE);
    TEST_ASSERT_FALSE(g_stream_fin);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

void test_quic_conn_final_size()
{
    // RFC 9000 sec 4.5: each of these changes the end of the stream.
    open_app();
    recv_stream(0, 0, 0, "abcd", 4, EMBED_FALSE);
    recv_stream(1, 0, 0, "", 0, EMBED_TRUE); // an end before the bytes that came
    assert_refused(PROTOCORE_QUIC_ERR_FINAL_SIZE);

    open_app();
    recv_stream(0, 0, 0, "abcd", 4, EMBED_TRUE);
    recv_stream(1, 0, 4, "e", 1, EMBED_FALSE); // data past the end
    assert_refused(PROTOCORE_QUIC_ERR_FINAL_SIZE);

    open_app();
    recv_stream(0, 0, 0, "abcd", 4, EMBED_TRUE);
    recv_stream(1, 0, 0, "ab", 2, EMBED_TRUE); // a second, different end
    assert_refused(PROTOCORE_QUIC_ERR_FINAL_SIZE);

    embed_u8 fr[32];
    open_app();
    recv_stream(0, 0, 0, "abcd", 4, EMBED_FALSE);
    recv_app(1, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 1, 3));
    assert_refused(PROTOCORE_QUIC_ERR_FINAL_SIZE);

    open_app();
    recv_stream(0, 0, 0, "abcd", 4, EMBED_TRUE);
    recv_app(1, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 1, 5));
    assert_refused(PROTOCORE_QUIC_ERR_FINAL_SIZE);
}

void test_quic_conn_loss_from_client()
{
    open_app();
    recv_stream(0, 0, 0, "ab", 2, EMBED_FALSE);
    // Packet 1 with "cd" got lost.
    recv_stream(2, 0, 4, "ef", 2, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(2, g_stream_len);
    recv_stream(3, 0, 2, "cd", 2, EMBED_FALSE);
    recv_stream(4, 0, 4, "ef", 2, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("abcdef", g_stream_data, 6);
    TEST_ASSERT_TRUE(g_stream_fin);

    // The ACK has 3 and 4, and 0. It does not have 1 and 2.
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_ACK, &f));
    TEST_ASSERT_EQUAL_UINT64(4, f.ack.largest);
    TEST_ASSERT_EQUAL_UINT64(1, f.ack.first_range);
    TEST_ASSERT_EQUAL_UINT64(1, f.ack.range_count);
    TEST_ASSERT_EQUAL_UINT(2, f.ack.ranges_len);
    TEST_ASSERT_EQUAL_HEX8(1, f.ack.ranges[0]);
    TEST_ASSERT_EQUAL_HEX8(0, f.ack.ranges[1]);
}

void test_quic_conn_loss_from_server()
{
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    const embed_u64 first = g_qc.space[QUIC_ENC_APP].next_pn;
    static const char *const part[4] = {"a", "b", "c", "d"};
    for (embed_word i = 0; i < 4; i++)
    {
        TEST_ASSERT_EQUAL_UINT(1, queue_stream(0, part[i], 1, (embed_bool)(i == 3)));
        TEST_ASSERT_TRUE(send_app() > 0);
    }
    // The client has the last packet only. The first one is three before it, and it counts as lost.
    recv_ack(1, first + 3u, 0);
    QuicStream *const st = entry_of(0);
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_EQUAL_UINT(0, st->tx_sent);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT64(0, f.stream.offset);
    TEST_ASSERT_EQUAL_UINT64(4, f.stream.length);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("abcd", f.stream.data, 4);
    TEST_ASSERT_TRUE(f.stream.fin);
    TEST_ASSERT_EQUAL_UINT64(4, g_qc.tx_total); // a byte counts one time against the limit

    // An ACK of the first pass does not end the stream. An ACK of the second pass does.
    recv_ack(2, first + 1u, 1);
    TEST_ASSERT_EQUAL_UINT(0, g_closed_count);
    recv_ack(3, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_EQUAL_UINT(1, g_closed_count);
    TEST_ASSERT_EQUAL_UINT64(0, g_closed_id);
    TEST_ASSERT_NULL(entry_of(0));
}

void test_quic_conn_ack_of_unsent_packet()
{
    open_app();
    recv_ack(0, g_qc.space[QUIC_ENC_APP].next_pn, 0);
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
}

void test_quic_conn_many_requests()
{
    open_app();
    embed_u64 pn = 0;
    embed_bool raised = EMBED_FALSE;
    for (embed_u64 i = 0; i < 100; i++)
    {
        const embed_u64 id = i * 4u;
        g_stream_len = 0;
        recv_stream(pn++, id, 0, "GET", 3, EMBED_TRUE);
        TEST_ASSERT_FALSE(g_qc.close_queued);
        TEST_ASSERT_EQUAL_UINT(3, g_stream_len);
        TEST_ASSERT_EQUAL_UINT64(id, g_stream_id);
        TEST_ASSERT_EQUAL_UINT(2, queue_stream(id, "OK", 2, EMBED_TRUE));
        TEST_ASSERT_TRUE(send_app() > 0);
        QuicFrameHeader f;
        if (sent_frame(QUIC_FT_MAX_STREAMS_BIDI, &f))
        {
            raised = EMBED_TRUE;
        }
        TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
        TEST_ASSERT_EQUAL_UINT64(id, f.stream.id);
        recv_ack(pn++, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
        TEST_ASSERT_EQUAL_UINT(i + 1u, g_closed_count);
    }
    TEST_ASSERT_TRUE(raised);
    TEST_ASSERT_EQUAL_UINT64(100, g_qc.bidi.base);

    // A late copy of a frame does not open an ended stream, and no data goes out on one.
    g_stream_len = 0;
    recv_stream(pn++, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
    TEST_ASSERT_NULL(entry_of(0));
    TEST_ASSERT_EQUAL_UINT(0, queue_stream(0, "OK", 2, EMBED_TRUE));
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

void test_quic_conn_requests_end_out_of_order()
{
    open_app();
    recv_stream(0, 0, 0, "a", 1, EMBED_TRUE);
    recv_stream(1, 4, 0, "b", 1, EMBED_TRUE);
    (void)queue_stream(4, "B", 1, EMBED_TRUE);
    TEST_ASSERT_TRUE(send_app() > 0);
    recv_ack(2, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_EQUAL_UINT64(4, g_closed_id);
    TEST_ASSERT_EQUAL_UINT64(0, g_qc.bidi.base);
    TEST_ASSERT_EQUAL_HEX64(2, g_qc.bidi.ended);
    g_stream_len = 0;
    recv_stream(5, 4, 0, "b", 1, EMBED_TRUE); // a late copy of the request that ended
    TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
    TEST_ASSERT_EQUAL_UINT(0, queue_stream(4, "C", 1, EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT(1, queue_stream(4u * 70u, "C", 1, EMBED_FALSE)); // a number past the window
    entry_of(4u * 70u)->id = 0xFFFFFFFFFFFFFFFFull;
    (void)queue_stream(0, "A", 1, EMBED_TRUE);
    TEST_ASSERT_TRUE(send_app() > 0);
    recv_ack(3, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_EQUAL_UINT64(0, g_closed_id);
    TEST_ASSERT_EQUAL_UINT64(2, g_qc.bidi.base);
    TEST_ASSERT_EQUAL_HEX64(0, g_qc.bidi.ended);
}

void test_quic_conn_client_resets_request()
{
    open_app();
    embed_u8 fr[32];
    recv_stream(0, 0, 0, "GE", 2, EMBED_FALSE);
    recv_app(1, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0x10c, 7));
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(7, g_qc.rx_total); // the final size counts against the limit (sec 4.5)
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_RESET_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT64(0, f.stream_ctl.id);
    TEST_ASSERT_EQUAL_UINT64(0x10c, f.stream_ctl.value);
    TEST_ASSERT_EQUAL_UINT64(0, f.stream_ctl.size);
    TEST_ASSERT_EQUAL_UINT(0, queue_stream(0, "OK", 2, EMBED_TRUE));

    // A second RESET_STREAM changes nothing.
    recv_app(2, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0x10c, 7));
    TEST_ASSERT_EQUAL_UINT64(7, g_qc.rx_total);
    TEST_ASSERT_EQUAL_UINT(0, g_closed_count);
    recv_ack(3, g_qc.space[QUIC_ENC_APP].next_pn - 1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u);
    TEST_ASSERT_EQUAL_UINT(1, g_closed_count);
    TEST_ASSERT_NULL(entry_of(0));
}

void test_quic_conn_client_stops_answer()
{
    open_app();
    embed_u8 fr[32];
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(5, queue_stream(0, "HELLO", 5, EMBED_FALSE));
    TEST_ASSERT_TRUE(send_app() > 0);
    const embed_word fl = QuicFrame.build_stop_sending(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0x10c);
    recv_app(1, fr, fl);
    recv_app(2, fr, fl);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_RESET_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT64(0x10c, f.stream_ctl.value);
    TEST_ASSERT_EQUAL_UINT64(5, f.stream_ctl.size);

    // The RESET_STREAM goes out again after a timeout.
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.timeout_args.now_ms = 1000 + PROTOCORE_QUIC_PTO_MS + 1;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_RESET_STREAM, &f));
    TEST_ASSERT_FALSE(sent_frame(QUIC_FT_STREAM, &f));
    recv_ack(3, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_EQUAL_UINT(1, g_closed_count);
}

void test_quic_conn_stop_client_data()
{
    open_app();
    recv_stream(0, 0, 0, "PUT", 3, EMBED_FALSE);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_stop_args.stream_id = 0;
    QuicConnV.stream_stop_args.error_code = 0x100;
    QuicConn.stream_stop(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT(3, queue_stream(0, "413", 3, EMBED_TRUE));
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STOP_SENDING, &f));
    TEST_ASSERT_EQUAL_UINT64(0, f.stream_ctl.id);
    TEST_ASSERT_EQUAL_UINT64(0x100, f.stream_ctl.value);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
    TEST_ASSERT_TRUE(f.stream.fin);

    QuicConnV.stream_stop_args.stream_id = 400;
    QuicConn.stream_stop(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_conn_obeys_client_limits()
{
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    g_qc.tx_limit = 3;
    TEST_ASSERT_EQUAL_UINT(10, queue_stream(0, "0123456789", 10, EMBED_TRUE));
    QuicStream *const st = entry_of(0);
    TEST_ASSERT_NOT_NULL(st);
    st->tx_limit = 5;
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_EQUAL_UINT(3, st->tx_sent);
    TEST_ASSERT_FALSE(st->tx_fin_sent);
    TEST_ASSERT_EQUAL_UINT(0, send_app());

    embed_u8 fr[32];
    recv_app(1, fr, QuicFrame.build_max_data(quic_frame_work, fr, EMBED_SIZEOF(fr), 100));
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_EQUAL_UINT(5, st->tx_sent);

    const embed_u8 more[3] = {QUIC_FT_MAX_STREAM_DATA, 0x00, 0x14};
    recv_app(2, more, EMBED_SIZEOF(more));
    const embed_u8 less[3] = {QUIC_FT_MAX_STREAM_DATA, 0x00, 0x01};
    recv_app(3, less, EMBED_SIZEOF(less));
    TEST_ASSERT_EQUAL_UINT64(20, st->tx_limit);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_EQUAL_UINT(10, st->tx_sent);
    TEST_ASSERT_TRUE(st->tx_fin_sent);
    TEST_ASSERT_EQUAL_UINT64(10, g_qc.tx_total);
}

void test_quic_conn_holds_client_to_limits()
{
    // The limit of the connection goes up when the client used half of the step.
    open_app();
    g_qc.rx_window = 10;
    g_qc.rx_limit = 10;
    recv_stream(0, 0, 0, "abcdef", 6, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT64(16, g_qc.rx_limit);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_MAX_DATA, &f));
    TEST_ASSERT_EQUAL_UINT64(16, f.max_data.max);
    recv_stream(1, 0, 6, "0123456789X", 11, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(6, g_stream_len);
    assert_refused(QUIC_ERR_FLOW_CONTROL);

    open_app();
    g_qc.rx_bidi_limit = 4;
    recv_stream(0, 0, 0, "abcde", 5, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
    assert_refused(QUIC_ERR_FLOW_CONTROL);

    open_app();
    recv_stream(0, 2, 1020, "abcde", 5, EMBED_FALSE);
    assert_refused(QUIC_ERR_FLOW_CONTROL);

    open_app();
    g_qc.rx_limit = 4;
    embed_u8 fr[32];
    recv_app(0, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 1, 5));
    assert_refused(QUIC_ERR_FLOW_CONTROL);
}

void test_quic_conn_wrong_stream_kind()
{
    // RFC 9000 sec 19.4 to 19.10: a frame for a stream that cannot take it.
    embed_u8 fr[32];
    open_app();
    recv_stream(0, 1, 0, "x", 1, EMBED_FALSE);
    assert_refused(PROTOCORE_QUIC_ERR_STREAM_STATE);

    open_app();
    recv_stream(0, 3, 0, "x", 1, EMBED_FALSE);
    assert_refused(PROTOCORE_QUIC_ERR_STREAM_STATE);

    open_app();
    recv_app(0, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 3, 1, 0));
    assert_refused(PROTOCORE_QUIC_ERR_STREAM_STATE);

    open_app();
    recv_app(0, fr, QuicFrame.build_stop_sending(quic_frame_work, fr, EMBED_SIZEOF(fr), 2, 1));
    assert_refused(PROTOCORE_QUIC_ERR_STREAM_STATE);
}

void test_quic_conn_server_control_streams()
{
    open_app();
    const embed_word before = (embed_word)g_qc.bidi.limit;
    for (embed_u64 id = 3; id <= 11; id += 4)
    {
        TEST_ASSERT_EQUAL_UINT(1, queue_stream(id, "\x02", 1, EMBED_FALSE));
    }
    TEST_ASSERT_TRUE(send_app() > 0);

    // The client must not end a control stream (RFC 9114 sec 6.2.1), and the server does not end it either.
    embed_u8 fr[32];
    recv_app(0, fr, QuicFrame.build_stop_sending(quic_frame_work, fr, EMBED_SIZEOF(fr), 3, 1));
    TEST_ASSERT_FALSE(entry_of(3)->tx_reset);

    // The entries are free when the client has the data, and it can then open more requests.
    recv_ack(1, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_NULL(entry_of(3));
    TEST_ASSERT_NULL(entry_of(7));
    TEST_ASSERT_NULL(entry_of(11));
    TEST_ASSERT_EQUAL_UINT(0, g_closed_count);
    TEST_ASSERT_EQUAL_UINT64(before + 3u, g_qc.bidi.limit);

    // A late frame about one of them has no effect.
    recv_app(2, fr, QuicFrame.build_stop_sending(quic_frame_work, fr, EMBED_SIZEOF(fr), 3, 1));
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

void test_quic_conn_client_ends_control_stream()
{
    open_app();
    recv_stream(0, 2, 0, "x", 1, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(1, g_closed_count);
    TEST_ASSERT_EQUAL_UINT64(2, g_closed_id);
    TEST_ASSERT_EQUAL_UINT64(1, g_qc.uni.base);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_MAX_STREAMS_UNI, &f));
}

void test_quic_conn_path_challenge()
{
    open_app();
    const embed_u8 ask[9] = {QUIC_FT_PATH_CHALLENGE, 1, 2, 3, 4, 5, 6, 7, 8};
    recv_app(0, ask, EMBED_SIZEOF(ask));
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PATH_RESPONSE, &f));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ask + 1, f.path.data, 8);
    TEST_ASSERT_EQUAL_UINT(0, send_app());
}

void test_quic_conn_packets_in_flight_are_bounded()
{
    open_app();
    embed_word sent = 0;
    for (embed_word i = 0; i < 2u * PROTOCORE_QUIC_INFLIGHT; i++)
    {
        TEST_ASSERT_EQUAL_UINT(1, queue_stream(0, "x", 1, EMBED_FALSE));
        sent += send_app() > 0 ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_QUIC_INFLIGHT - 1u, sent); // the HANDSHAKE_DONE has one entry

    // An ACK that we owe goes out with a full table.
    const embed_u8 ping[1] = {QUIC_FT_PING};
    recv_app(0, ping, EMBED_SIZEOF(ping));
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_ACK, &f));
    TEST_ASSERT_FALSE(sent_frame(QUIC_FT_STREAM, &f));

    // The remainder goes out after an ACK.
    recv_ack(1, g_qc.space[QUIC_ENC_APP].next_pn - 1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicStream *const st = entry_of(0);
    TEST_ASSERT_EQUAL_UINT(2u * PROTOCORE_QUIC_INFLIGHT, st->tx_sent);
}

void test_quic_conn_frame_dispatch_variants()
{
    // An ACK with the ECN counts, and then an older ACK.
    open_app();
    (void)queue_stream(0, "x", 1, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_EQUAL_UINT64(2, g_qc.space[QUIC_ENC_APP].next_pn);
    const embed_u8 ack_ecn[8] = {QUIC_FT_ACK_ECN, 1, 0, 0, 0, 0, 0, 0};
    recv_app(0, ack_ecn, EMBED_SIZEOF(ack_ecn));
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_INT64(1, g_qc.space[QUIC_ENC_APP].largest_acked);
    TEST_ASSERT_FALSE(g_qc.space[QUIC_ENC_APP].ack_eliciting_rx);
    recv_ack(1, 0, 0);
    TEST_ASSERT_EQUAL_INT64(1, g_qc.space[QUIC_ENC_APP].largest_acked);

    open_app();
    const embed_u8 app_close[3] = {QUIC_FT_CONNECTION_CLOSE_APP, 0x05, 0x00};
    recv_app(0, app_close, EMBED_SIZEOF(app_close));
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);
    TEST_ASSERT_FALSE(g_qc.space[QUIC_ENC_APP].ack_eliciting_rx);

    // The server keeps no state for these.
    open_app();
    const embed_u8 misc[4] = {QUIC_FT_MAX_STREAMS_BIDI, 0x08, QUIC_FT_DATA_BLOCKED, 0x05};
    recv_app(0, misc, EMBED_SIZEOF(misc));
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_APP].ack_eliciting_rx);
}

void test_quic_recv_zero_version()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[8] = {QUIC_FT_PING};
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, 1);
    dg[1] = dg[2] = dg[3] = dg[4] = 0x00;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

void test_quic_recv_older_packet_number()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 fr[24] = {QUIC_FT_PING};
    embed_u8 dg[256];

    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 5, &init.client, fr,
                               EMBED_SIZEOF(fr));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT64(5, g_qc.space[QUIC_ENC_INITIAL].rx.largest);

    dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, 8, CLIENT_SCID, 4, 1, &init.client, fr,
                    EMBED_SIZEOF(fr));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT64(5, g_qc.space[QUIC_ENC_INITIAL].rx.largest);
}

void test_quic_recv_short_header_decrypt_failure()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));

    embed_u8 fr[32];
    embed_word quic_frame_n = QuicFrame.build_ping(quic_frame_work, fr, EMBED_SIZEOF(fr));
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (fr + fl), .val = (embed_u8)(0), .bytes = (20));
    fl += 20;
    embed_u8 dg[256];
    embed_word dl = build_short(dg, EMBED_SIZEOF(dg), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 0, &apc, fr, fl);
    dg[dl - 1] ^= 0xFF;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}

void test_quic_conn_crypto_after_handshake_done()
{
    open_app();
    TEST_ASSERT_EQUAL_HEX32(0u, g_qc.control_due & CTL_HANDSHAKE_DONE);
    g_hs_done = EMBED_FALSE;

    // RFC 9001 sec 4.9.2: a late Handshake packet has no effect after the end of the handshake.
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_HANDSHAKE].discarded);
    QuicPacketKeys keys = g_qc.tls.hs_client;
    const embed_u64 off = g_qc.space[QUIC_ENC_HANDSHAKE].crypto_rx_off;
    const embed_u8 frag[2] = {0xFE, 0xFF};
    embed_u8 fr[64] = {0};
    (void)QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), off, frag, EMBED_SIZEOF(frag));
    embed_u8 dg[256];
    const embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_HANDSHAKE, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                     EMBED_SIZEOF(CLIENT_SCID), 7, &keys, fr, 40);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT64(off, g_qc.space[QUIC_ENC_HANDSHAKE].crypto_rx_off);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_FALSE(g_hs_done);
    TEST_ASSERT_EQUAL_UINT8(QTLS_DONE, g_qc.tls.state);
}

void test_quic_conn_close_after_peer_close()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    embed_u8 fr[32];
    embed_word quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, fr, EMBED_SIZEOF(fr), EMBED_FALSE,
                                                               QUIC_ERR_NO_ERROR, 0, EMBED_NULL, 0);
    embed_word fl = quic_frame_n;
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.closed);
    TEST_ASSERT_TRUE(g_qc.draining);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = QUIC_ERR_FRAME_ENCODING;
    QuicConn.close(g_qc_ctx);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    embed_u8 out[512];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_quic_conn_close_queued_then_peer_close()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);

    g_qc.address_validated = EMBED_TRUE;
    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    for (int i = 0; i < 8 && QuicConnV.n > 0; i++)
    {
    }
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = QUIC_ERR_NO_ERROR;
    QuicConn.close(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.close_queued);

    embed_u8 fr[32];
    embed_word quic_frame_n = QuicFrame.build_connection_close(quic_frame_work, fr, EMBED_SIZEOF(fr), EMBED_FALSE,
                                                               QUIC_ERR_NO_ERROR, 0, EMBED_NULL, 0);
    embed_word fl = quic_frame_n;
    embed_u8 dg[256];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 1, &init.client, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.draining);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    TEST_ASSERT_TRUE(g_qc.close_sent);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_quic_conn_close_send_no_room()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = QUIC_ERR_NO_ERROR;
    QuicConn.close(g_qc_ctx);
    embed_u8 tiny[8];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = tiny;
    QuicConnV.send_args.cap = EMBED_SIZEOF(tiny);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
    TEST_ASSERT_FALSE(g_qc.close_sent);
    TEST_ASSERT_FALSE(g_qc.closed);

    embed_u8 out[512];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    TEST_ASSERT_TRUE(g_qc.close_sent);
}

void test_quic_conn_close_level_out_of_range()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = QUIC_ERR_NO_ERROR;
    QuicConn.close(g_qc_ctx);
    g_qc.close_level = 200;
    embed_u8 out[512];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);
}

void test_quic_conn_highest_sealed_level_fallback()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    for (int l = QUIC_ENC_INITIAL; l <= QUIC_ENC_APP; l++)
    {
        g_qc.space[l].discarded = EMBED_TRUE;
    }

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = QUIC_ERR_NO_ERROR;
    QuicConn.close(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT8(QUIC_ENC_INITIAL, g_qc.close_level);
}

void test_quic_conn_crypto_flight_fragmented()
{
    fill();
    static embed_u8 big_cert[1500];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big_cert), .val = (embed_u8)(0x30), .bytes = (EMBED_SIZEOF(big_cert)));
    QuicTlsConfig cfg;
    make_cfg(&cfg);
    cfg.cert_der = big_cert;
    cfg.cert_len = EMBED_SIZEOF(big_cert);

    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.init_args.odcid = ODCID;
    QuicConnV.init_args.odcid_len = (embed_u8)(EMBED_SIZEOF(ODCID));
    QuicConnV.init_args.peer_scid = CLIENT_SCID;
    QuicConnV.init_args.peer_scid_len = (embed_u8)(EMBED_SIZEOF(CLIENT_SCID));
    QuicConnV.init_args.our_scid = SERVER_SCID;
    QuicConnV.init_args.our_scid_len = (embed_u8)(EMBED_SIZEOF(SERVER_SCID));
    QuicConnV.cb = cb;
    QuicConn.init(g_qc_ctx);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    QuicTransportParams ctp;
    QuicTp.defaults(quic_tp_work, &ctp);
    own_scid(&ctp, EMBED_SIZEOF(CLIENT_SCID));
    embed_u8 ctp_enc[128];
    embed_word quic_tp_n = QuicTp.encode(quic_tp_work, &ctp, ctp_enc, EMBED_SIZEOF(ctp_enc));
    embed_word ctp_len = quic_tp_n;
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_PRIV, client_pub);
    embed_u8 chb[512];
    embed_word ch_len = build_client_hello(chb, client_pub, ctp_enc, ctp_len);
    embed_u8 frames[1200];
    embed_word quic_frame_n = QuicFrame.build_crypto(quic_frame_work, frames, EMBED_SIZEOF(frames), 0, chb, ch_len);
    embed_word fl = quic_frame_n;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1100 - fl));
    fl = 1100;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT8(QTLS_WAIT_FINISHED, g_qc.tls.state);

    embed_word hs_flight_len = 0;
    QuicTlsServerV.flight_args.qt = &g_qc.tls;
    QuicTlsServerV.flight_args.level = QUIC_ENC_HANDSHAKE;
    QuicTlsServerV.flight_args.len = &hs_flight_len;
    QuicTlsServer.flight(quic_tls_work);
    (void)QuicTlsServerV.bytes;
    TEST_ASSERT_TRUE(hs_flight_len > PROTOCORE_QUIC_MAX_DATAGRAM);

    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    embed_word first = QuicConnV.n;
    TEST_ASSERT_TRUE(first > 0);
    embed_u64 sent_after_first = g_qc.space[QUIC_ENC_HANDSHAKE].crypto_tx_off;
    TEST_ASSERT_TRUE(sent_after_first > 0);
    TEST_ASSERT_TRUE(sent_after_first < hs_flight_len);

    g_qc.address_validated = EMBED_TRUE;
    embed_word total = sent_after_first;
    for (int i = 0; i < 8 && total < hs_flight_len; i++)
    {
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.send_args.out = out;
        QuicConnV.send_args.cap = EMBED_SIZEOF(out);
        QuicConn.send(g_qc_ctx);
        TEST_ASSERT_TRUE(QuicConnV.n > 0);
        total = g_qc.space[QUIC_ENC_HANDSHAKE].crypto_tx_off;
    }
    TEST_ASSERT_EQUAL_UINT64(hs_flight_len, total);
}

void test_quic_conn_stream_tx_partitioning()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));

    embed_u8 d[2] = {0x11, 0x22};
    embed_u8 fr[64];
    embed_word quic_frame_n = QuicFrame.build_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0, d, 2, EMBED_FALSE);
    embed_word fl = quic_frame_n;
    embed_u8 sdg[256];
    embed_word sl = build_short(sdg, EMBED_SIZEOF(sdg), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 1, &apc, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = sdg;
    QuicConnV.recv_args.len = sl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    (void)QuicConnV.n;

    static embed_u8 big[PROTOCORE_QUIC_STREAM_TX - 64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(big)));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = big;
    QuicConnV.stream_send_args.len = EMBED_SIZEOF(big);
    QuicConnV.stream_send_args.fin = EMBED_TRUE;
    QuicConn.stream_send(g_qc_ctx);
    embed_word queued = QuicConnV.n;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(big), queued);
    QuicStream *st = EMBED_NULL;
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (g_qc.streams[i].id == 0)
        {
            st = &g_qc.streams[i];
        }
    }
    TEST_ASSERT_NOT_NULL(st);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    (void)QuicConnV.n;
    TEST_ASSERT_TRUE(st->tx_sent > 0);
    TEST_ASSERT_TRUE(st->tx_sent < st->tx_have);
    TEST_ASSERT_EQUAL_UINT(st->tx_sent, st->tx_high);
    TEST_ASSERT_FALSE(st->tx_fin_sent);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    TEST_ASSERT_EQUAL_UINT(st->tx_have, st->tx_sent);
    TEST_ASSERT_TRUE(st->tx_fin_sent);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = d;
    QuicConnV.stream_send_args.len = 2;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n); // no data goes after the FIN
}

void test_quic_conn_stream_fin_only()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));

    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"BODY";
    QuicConnV.stream_send_args.len = 4;
    QuicConnV.stream_send_args.fin = EMBED_FALSE;
    QuicConn.stream_send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(4, QuicConnV.n);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);
    QuicStream *st = EMBED_NULL;
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (g_qc.streams[i].id == 0)
        {
            st = &g_qc.streams[i];
        }
    }
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_EQUAL_UINT(st->tx_have, st->tx_sent);
    TEST_ASSERT_FALSE(st->tx_fin_sent);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"";
    QuicConnV.stream_send_args.len = 0;
    QuicConnV.stream_send_args.fin = EMBED_TRUE;
    QuicConn.stream_send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
    TEST_ASSERT_TRUE(st->tx_fin);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    embed_word n = QuicConnV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_TRUE(st->tx_fin_sent);

    embed_u8 plain[PROTOCORE_QUIC_MAX_DATAGRAM];
    embed_word pt = open_short(out, n, EMBED_SIZEOF(CLIENT_SCID), &aps, plain);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, pt);
    QuicFrameHeader f;
    embed_word quic_frame_n = QuicFrame.parse(quic_frame_work, plain, pt, &f);
    embed_word got = quic_frame_n;
    TEST_ASSERT_TRUE(got > 0);
    TEST_ASSERT_TRUE(f.type >= QUIC_FT_STREAM);
    TEST_ASSERT_EQUAL_UINT64(0, f.stream.length);
    TEST_ASSERT_TRUE(f.stream.fin);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_quic_conn_stream_tx_datagram_full()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));

    static embed_u8 payload[500];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (payload), .val = (embed_u8)(0x77), .bytes = (EMBED_SIZEOF(payload)));
    embed_u64 ids[PROTOCORE_QUIC_MAX_STREAMS];
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        ids[i] = 0x3F00000000000000ull + (embed_u64)(i * 4);
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.stream_send_args.stream_id = ids[i];
        QuicConnV.stream_send_args.data = payload;
        QuicConnV.stream_send_args.len = EMBED_SIZEOF(payload);
        QuicConnV.stream_send_args.fin = EMBED_FALSE;
        QuicConn.stream_send(g_qc_ctx);
        TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(payload), QuicConnV.n);
    }

    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    (void)QuicConnV.n;

    embed_word untouched = 0, partial = 0;
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        for (embed_word j = 0; j < PROTOCORE_QUIC_MAX_STREAMS; j++)
        {
            if (g_qc.streams[j].id == ids[i])
            {
                if (g_qc.streams[j].tx_sent == 0)
                {
                    untouched++;
                }
                else if (g_qc.streams[j].tx_sent < g_qc.streams[j].tx_have)
                {
                    partial++;
                }
            }
        }
    }
    TEST_ASSERT_TRUE(untouched > 0);
    TEST_ASSERT_TRUE(partial > 0);

    g_qc.address_validated = EMBED_TRUE;
    for (int round = 0; round < 20; round++)
    {
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.send_args.out = out;
        QuicConnV.send_args.cap = EMBED_SIZEOF(out);
        QuicConn.send(g_qc_ctx);
        (void)QuicConnV.n;
    }
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        for (embed_word j = 0; j < PROTOCORE_QUIC_MAX_STREAMS; j++)
        {
            if (g_qc.streams[j].id == ids[i])
            {
                TEST_ASSERT_EQUAL_UINT(g_qc.streams[j].tx_have, g_qc.streams[j].tx_sent);
            }
        }
    }
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_quic_conn_stream_send_clamped()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);

    static embed_u8 huge[PROTOCORE_QUIC_STREAM_TX + 512];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (huge), .val = (embed_u8)(0x2B), .bytes = (EMBED_SIZEOF(huge)));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = huge;
    QuicConnV.stream_send_args.len = EMBED_SIZEOF(huge);
    QuicConnV.stream_send_args.fin = EMBED_TRUE;
    QuicConn.stream_send(g_qc_ctx);
    embed_word took = QuicConnV.n;
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_QUIC_STREAM_TX, took);

    QuicStream *st = EMBED_NULL;
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (g_qc.streams[i].id == 0)
        {
            st = &g_qc.streams[i];
        }
    }
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_QUIC_STREAM_TX, st->tx_have);
    TEST_ASSERT_FALSE(st->tx_fin);
}

void test_quic_conn_stream_send_sentinel_id()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 0xFFFFFFFFFFFFFFFFull;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"hi";
    QuicConnV.stream_send_args.len = 2;
    QuicConnV.stream_send_args.fin = EMBED_TRUE;
    QuicConn.stream_send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(2, QuicConnV.n);
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        TEST_ASSERT_EQUAL_UINT64(0xFFFFFFFFFFFFFFFFull, g_qc.streams[i].id);
    }

    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

void test_quic_conn_pto_backoff_ceiling()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);
    embed_u8 out[2048];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.n > 0);

    embed_u32 now = 1000;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = now;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.pto_armed);
    g_qc.address_validated = EMBED_TRUE;

    for (int i = 0; i < 12; i++)
    {
        now = g_qc.pto_deadline_ms + 1;
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.timeout_args.now_ms = now;
        QuicConn.on_timeout(g_qc_ctx);
        QuicConnV.send_args.out = out;
        QuicConnV.send_args.cap = EMBED_SIZEOF(out);
        QuicConn.send(g_qc_ctx);
        TEST_ASSERT_TRUE(QuicConnV.n > 0);
    }
    TEST_ASSERT_EQUAL_UINT8(8, g_qc.pto_count);

    g_qc.pto_count = 40;
    g_qc.pto_armed = EMBED_FALSE;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 0;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.pto_armed);
    TEST_ASSERT_EQUAL_UINT32(2097152000u, g_qc.pto_deadline_ms);
}

void test_quic_conn_ack_owed_without_rx()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));
    embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);

    g_qc.space[QUIC_ENC_APP].ack_eliciting_rx = EMBED_TRUE;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_APP].ack_eliciting_rx);
}

void test_quic_conn_close_level_without_keys()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);

    embed_u8 fr[64] = {QUIC_FT_PING};
    embed_u8 dg[512];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, EMBED_SIZEOF(fr));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT8(QTLS_START, g_qc.tls.state);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.close_args.error_code = QUIC_ERR_NO_ERROR;
    QuicConn.close(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    g_qc.close_level = QUIC_ENC_APP;
    TEST_ASSERT_FALSE(g_qc.space[QUIC_ENC_APP].discarded);

    embed_u8 out[512];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    embed_word n = QuicConnV.n;
    TEST_ASSERT_TRUE(n > 0);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);

    embed_u8 plain[512];
    embed_word wire = 0;
    embed_u8 type = 0;
    embed_word pt = open_long(out, n, &init.server, plain, &wire, &type);
    TEST_ASSERT_EQUAL_UINT8(QUIC_LP_INITIAL, type);
    TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, pt);
    TEST_ASSERT_TRUE(has_frame(plain, pt, QUIC_FT_CONNECTION_CLOSE));
}

void test_quic_conn_is_closed_draining_only()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);

    g_qc.draining = EMBED_TRUE;
    TEST_ASSERT_FALSE(g_qc.closed);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);
}

void test_quic_conn_pto_outstanding_per_space()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    static const int levels[3] = {QUIC_ENC_INITIAL, QUIC_ENC_HANDSHAKE, QUIC_ENC_APP};

    for (int i = 0; i < 3; i++)
    {
        init_conn(&g_qc, &cb);

        pn_sent(&g_qc.space[levels[i]].tx, 3, (QuicPnContent){.control = CTL_CRYPTO});
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.timeout_args.now_ms = 1000;
        QuicConn.on_timeout(g_qc_ctx);
        TEST_ASSERT_TRUE(g_qc.pto_armed);
        TEST_ASSERT_EQUAL_UINT32(1000 + PROTOCORE_QUIC_PTO_MS, g_qc.pto_deadline_ms);
    }

    init_conn(&g_qc, &cb);
    g_qc.pto_armed = EMBED_TRUE;
    g_qc.pto_count = 3;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_FALSE(g_qc.pto_armed);
    TEST_ASSERT_EQUAL_UINT8(3, g_qc.pto_count); // only an ACK takes the backoff away

    init_conn(&g_qc, &cb);
    pn_sent(&g_qc.space[QUIC_ENC_APP].tx, 3, (QuicPnContent){.control = CTL_CRYPTO});
    g_qc.space[QUIC_ENC_APP].discarded = EMBED_TRUE;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_FALSE(g_qc.pto_armed);
}

void test_quic_conn_pto_disarms_when_all_acked()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_TRUE(g_qc.pto_armed);

    embed_u8 fr[32];
    embed_word quic_frame_n = QuicFrame.build_ack(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0, 0);
    embed_word fl = quic_frame_n;
    embed_u8 dg[256];
    embed_word dl = build_short(dg, EMBED_SIZEOF(dg), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 0, &apc, fr, fl);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_INT64(0, g_qc.space[QUIC_ENC_APP].largest_acked);

    g_qc.pto_armed = EMBED_TRUE;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 2000;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_FALSE(g_qc.pto_armed);
    TEST_ASSERT_EQUAL_UINT8(0, g_qc.pto_count);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
}

void test_quic_conn_pto_requeues_handshake_done_once()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    QuicPacketKeys apc, aps;
    complete_handshake(&g_qc, &cb, &init, &apc, &aps, EMBED_SIZEOF(CLIENT_SCID));
    TEST_ASSERT_EQUAL_HEX32(0u, g_qc.control_due & CTL_HANDSHAKE_DONE);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000 + PROTOCORE_QUIC_PTO_MS + 1;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_EQUAL_HEX32(CTL_HANDSHAKE_DONE, g_qc.control_due & CTL_HANDSHAKE_DONE);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = g_qc.pto_deadline_ms + 1;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_EQUAL_HEX32(CTL_HANDSHAKE_DONE, g_qc.control_due & CTL_HANDSHAKE_DONE);
}

// A send with @p cap octets of room. Returns the length of the datagram.
static embed_word send_small(embed_word cap)
{
    static embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = cap;
    QuicConn.send(g_qc_ctx);
    return QuicConnV.n;
}

// Each entry needs a connection, and some need an operand. Without it, the entry changes nothing and reports it.
void test_quic_conn_entries_refuse_a_missing_operand()
{
    QuicTlsConfig cfg;
    fill();
    make_cfg(&cfg);
    void (*const entries[])(embed_u8 *) = {QuicConn.init,        QuicConn.callbacks,      QuicConn.recv,
                                           QuicConn.send,        QuicConn.on_timeout,     QuicConn.stream_send,
                                           QuicConn.stream_stop, QuicConn.owns,           QuicConn.close,
                                           QuicConn.close_app,   QuicConn.is_established, QuicConn.is_closed};
    for (embed_word k = 0; k < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); k++)
    {
        QuicConnV.ok = EMBED_TRUE;
        entries[k](EMBED_NULL);
        TEST_ASSERT_FALSE(QuicConnV.ok);
    }
    TEST_ASSERT_TRUE_MESSAGE(QuicConnV.closed, "a connection that does not exist counts as open");

    QuicConnV.bind.b = EMBED_NULL;
    QuicConnV.init_args.cfg = &cfg;
    QuicConnV.ok = EMBED_TRUE;
    QuicConn.init(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.init_args.cfg = EMBED_NULL;
    QuicConn.init(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);

    open_app();
    QuicConnV.recv_args.datagram = EMBED_NULL;
    QuicConnV.recv_args.len = 4;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    QuicConnV.send_args.out = EMBED_NULL;
    QuicConnV.send_args.cap = 100;
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
    QuicConnV.owns_args.dcid = EMBED_NULL;
    QuicConn.owns(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);

    // A context that no init opened has no octets, and thus no stream.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_qc2_ctx, .val = 0, .bytes = EMBED_SIZEOF(g_qc2_ctx));
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"x";
    QuicConnV.stream_send_args.len = 1;
    QuicConn.stream_send(g_qc2_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

// A connection with no callbacks takes a request, answers it and frees the entry of the stream.
void test_quic_conn_streams_with_no_callbacks()
{
    open_app();
    g_qc.cb.on_stream_data = EMBED_NULL;
    g_qc.cb.on_stream_closed = EMBED_NULL;
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
    TEST_ASSERT_EQUAL_UINT(2, queue_stream(0, "OK", 2, EMBED_TRUE));
    TEST_ASSERT_TRUE(send_app() > 0);
    recv_ack(1, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_NULL(entry_of(0));
    TEST_ASSERT_EQUAL_UINT(0, g_closed_count);
}

// The streams of the server can take each entry of the table. The client then gets no new request until entries are
// free. An entry with no data, or with data that did not go out, stays.
void test_quic_conn_server_streams_fill_the_table()
{
    open_app();
    for (embed_u64 i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        TEST_ASSERT_EQUAL_UINT(i == 1u ? 0u : 1u, queue_stream(3u + 4u * i, "x", i == 1u ? 0u : 1u, EMBED_FALSE));
    }
    TEST_ASSERT_EQUAL_UINT(0, queue_stream(400, "x", 1, EMBED_FALSE)); // no entry is free
    const embed_u64 limit = g_qc.bidi.limit;
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_EQUAL_UINT(1, queue_stream(11, "y", 1, EMBED_FALSE));
    recv_ack(0, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_NULL(entry_of(3));
    TEST_ASSERT_NOT_NULL_MESSAGE(entry_of(7), "a stream with no data ended");
    TEST_ASSERT_NOT_NULL_MESSAGE(entry_of(11), "a stream with data that waits ended");
    TEST_ASSERT_TRUE(g_qc.bidi.limit >= limit);
}

// Sec 4.5: a copy of the data with no FIN, or with the same final size, changes nothing. A FIN before the final size is
// an error.
void test_quic_conn_final_size_copies()
{
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    recv_stream(1, 0, 0, "GE", 2, EMBED_FALSE);
    recv_stream(2, 0, 0, "GET", 3, EMBED_FALSE);
    recv_stream(3, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT(3, g_stream_len);
    recv_stream(4, 0, 0, "GE", 2, EMBED_TRUE);
    assert_refused(PROTOCORE_QUIC_ERR_FINAL_SIZE);
}

// Sec 3.5: a RESET_STREAM of the client ends only its own side. An answer that exists goes out, also an empty one.
void test_quic_conn_reset_keeps_an_answer()
{
    open_app();
    embed_u8 fr[32];
    recv_stream(0, 0, 0, "GE", 2, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(3, queue_stream(0, "404", 3, EMBED_TRUE));
    recv_app(1, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0x10c, 2));
    TEST_ASSERT_FALSE(entry_of(0)->tx_reset);

    recv_stream(2, 4, 0, "GE", 2, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(0, queue_stream(4, "", 0, EMBED_TRUE));
    recv_app(3, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 4, 0x10c, 2));
    TEST_ASSERT_FALSE(entry_of(4)->tx_reset);

    recv_stream(4, 2, 0, "x", 1, EMBED_FALSE);
    recv_app(5, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 2, 0x10c, 1));
    TEST_ASSERT_NULL(entry_of(2));
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// Sec 12.4: an Initial packet can have an ACK with ECN counts. This one names a packet that did not go out (sec 13.1).
void test_quic_conn_ack_ecn_in_initial()
{
    fill();
    init_conn(&g_qc, EMBED_NULL);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    const embed_u8 fr[20] = {QUIC_FT_ACK_ECN};
    embed_u8 dg[256];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.len = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                         EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, EMBED_SIZEOF(fr));
    QuicConnV.recv_args.datagram = dg;
    QuicConn.recv(g_qc_ctx);
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
    TEST_ASSERT_EQUAL_UINT64(QUIC_FT_ACK_ECN, g_qc.close_frame_type);
}

// Sec 10.2.1: after our own close, only a close of the peer has effect.
void test_quic_conn_frames_after_our_close()
{
    const embed_bool of_the_application[2] = {EMBED_FALSE, EMBED_TRUE};
    for (embed_word k = 0; k < 2; k++)
    {
        open_app();
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.close_args.error_code = QUIC_ERR_NO_ERROR;
        QuicConn.close(g_qc_ctx);
        recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
        TEST_ASSERT_EQUAL_UINT(0, g_stream_len);
        embed_u8 fr[32];
        recv_app(1, fr,
                 QuicFrame.build_connection_close(quic_frame_work, fr, EMBED_SIZEOF(fr), of_the_application[k], 0, 0,
                                                  EMBED_NULL, 0));
        QuicConn.is_closed(g_qc_ctx);
        TEST_ASSERT_TRUE(QuicConnV.closed);
    }
}

// A Handshake packet before the ClientHello has no keys, and it has no effect.
void test_quic_conn_handshake_packet_before_its_keys()
{
    fill();
    init_conn(&g_qc, EMBED_NULL);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    const embed_u8 fr[20] = {QUIC_FT_PING};
    embed_u8 dg[256];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.len = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_HANDSHAKE, ODCID, EMBED_SIZEOF(ODCID),
                                         CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, fr, EMBED_SIZEOF(fr));
    QuicConnV.recv_args.datagram = dg;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// Sec 17.3.1: a packet with a Reserved Bit that is not zero closes the connection.
void test_quic_conn_reserved_bits()
{
    open_app();
    embed_u8 dg[64] = {0};
    dg[0] = 0x40 | 0x08;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dg + 1, .src = SERVER_SCID, .bytes = EMBED_SIZEOF(SERVER_SCID));
    const embed_word pn_off = 1u + EMBED_SIZEOF(SERVER_SCID);
    dg[pn_off + 1u] = QUIC_FT_PING;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.len =
        QuicCrypto.packet_protect(quic_crypto_work, dg, EMBED_SIZEOF(dg), pn_off, 1, 0, 20, &g_apc, EMBED_FALSE);
    QuicConnV.recv_args.datagram = dg;
    QuicConn.recv(g_qc_ctx);
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
}

// With little room, a frame that does not fit waits for a later packet.
void test_quic_conn_frames_wait_for_room()
{
    open_app();
    embed_u8 fr[32];
    QuicFrameHeader f;
    recv_stream(0, 0, 0, "GE", 2, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0);
    recv_app(1, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, 0x10c, 2));
    g_qc.control_due |= CTL_MAX_DATA;
    // The header, the packet number, the tag and the PADDING take 1 + 4 + 1 + 16 + 4 octets.
    for (embed_word cap = 1; cap <= 28u; cap++)
    {
        (void)send_small(cap);
    }
    TEST_ASSERT_FALSE(entry_of(0)->tx_reset_sent);
    TEST_ASSERT_TRUE((g_qc.control_due & CTL_MAX_DATA) != 0u);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_RESET_STREAM, &f));
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_MAX_DATA, &f));
    recv_app(2, fr, QuicFrame.build_ping(quic_frame_work, fr, EMBED_SIZEOF(fr)));
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_FALSE_MESSAGE(sent_frame(QUIC_FT_RESET_STREAM, &f), "a RESET_STREAM went out two times");
}

// The first flight waits until a datagram has room for a part of it.
void test_quic_conn_crypto_waits_for_room()
{
    fill();
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
    g_qc.space[QUIC_ENC_INITIAL].ack_eliciting_rx = EMBED_FALSE;
    for (embed_word cap = 41; cap <= 60; cap++)
    {
        (void)send_small(cap);
        TEST_ASSERT_EQUAL_UINT64(0, g_qc.space[QUIC_ENC_INITIAL].crypto_tx_off);
    }
    TEST_ASSERT_TRUE(send_small(PROTOCORE_QUIC_MAX_DATAGRAM) > 0);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_INITIAL].crypto_tx_off > 0);
}

// Sec 3.5: STOP_SENDING goes out one time, and not after the client ended its data.
void test_quic_conn_stop_sending_goes_out_one_time()
{
    open_app();
    QuicFrameHeader f;
    recv_stream(0, 0, 0, "PUT", 3, EMBED_FALSE);
    recv_stream(1, 4, 0, "PUT", 3, EMBED_FALSE);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_stop_args.error_code = 0x100;
    QuicConnV.stream_stop_args.stream_id = 0;
    QuicConn.stream_stop(g_qc_ctx);
    QuicConnV.stream_stop_args.stream_id = 4;
    QuicConn.stream_stop(g_qc_ctx);
    recv_stream(2, 4, 3, "", 0, EMBED_TRUE);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STOP_SENDING, &f));
    TEST_ASSERT_EQUAL_UINT64(0, f.stream_ctl.id);
    TEST_ASSERT_EQUAL_UINT(1, queue_stream(0, "4", 1, EMBED_FALSE));
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_FALSE(sent_frame(QUIC_FT_STOP_SENDING, &f));
}

// Sec 4.1: a stream at its limit sends no more data. The FIN of an answer that is complete goes out one time.
void test_quic_conn_stream_at_its_limit()
{
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(4, queue_stream(0, "DATA", 4, EMBED_FALSE));
    entry_of(0)->tx_limit = 2;
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_EQUAL_UINT(2, entry_of(0)->tx_sent);
    TEST_ASSERT_EQUAL_UINT(0, send_app());
}

// A close at a level whose space ended goes out at the highest level with keys.
void test_quic_conn_close_at_a_level_that_ended()
{
    open_app();
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_INITIAL].discarded);
    queue_close(&g_qc, QUIC_ERR_PROTOCOL_VIOLATION, 0, QUIC_ENC_INITIAL, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_CONNECTION_CLOSE, &f));
}

// RFC 9001 sec 4.9.2: the Handshake space stays until the ACK of the Finished message went out.
void test_quic_conn_handshake_space_waits_for_its_ack()
{
    open_app();
    g_qc.space[QUIC_ENC_HANDSHAKE].discarded = EMBED_FALSE;
    g_qc.space[QUIC_ENC_HANDSHAKE].ack_eliciting_rx = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT(0, send_small(10));
    TEST_ASSERT_FALSE(g_qc.space[QUIC_ENC_HANDSHAKE].discarded);
    TEST_ASSERT_TRUE(send_small(PROTOCORE_QUIC_MAX_DATAGRAM) > 0);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_HANDSHAKE].discarded);
}

// Sec 19.6: a part of a TLS message in a 1-RTT packet changes nothing. The client sends no such message after the
// handshake. Thus the whole message closes the connection with the TLS alert unexpected_message.
void test_quic_conn_crypto_in_a_1rtt_packet()
{
    open_app();
    embed_u8 fr[32];
    const embed_u8 message[4] = {4, 0, 0, 0};
    g_hs_done = EMBED_FALSE;
    recv_app(0, fr, QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), 0, message, 2));
    TEST_ASSERT_FALSE_MESSAGE(g_hs_done, "the handshake ended two times");
    TEST_ASSERT_FALSE(g_qc.close_queued);
    recv_app(1, fr, QuicFrame.build_crypto(quic_frame_work, fr, EMBED_SIZEOF(fr), 2, message + 2, 2));
    assert_refused(QUIC_ERR_CRYPTO_BASE + 10u);
}

// ---------------------------------------------------------------------------
// One packet number space. RFC 9000 sec 13.1 and 19.3 give the ACK side: an endpoint acknowledges the packets that it
// processed, and no other. RFC 9002 sec 6.1.1 gives the loss side: three later packets make an earlier one lost.
// ---------------------------------------------------------------------------

static QuicPnRx g_rx;
static QuicPnTx g_tx;

static void space_begin(void)
{
    g_rx = (QuicPnRx){.largest = 0u};
    g_tx = (QuicPnTx){.sent = {{.pn = 0u}}};
}

static QuicPnContent stream(embed_u32 bit)
{
    return (QuicPnContent){.streams = 1u << bit};
}

void test_pn_first_packet_is_new()
{
    space_begin();
    TEST_ASSERT_FALSE(pn_duplicate(&g_rx, 0u));
    pn_came(&g_rx, 0u);
    TEST_ASSERT_TRUE(pn_duplicate(&g_rx, 0u));
    TEST_ASSERT_FALSE(pn_duplicate(&g_rx, 1u));
}

// The first packet that came can have any number. The module does not know the numbers before it, and they are new.
void test_pn_first_packet_with_a_high_number()
{
    space_begin();
    pn_came(&g_rx, 1000u);
    TEST_ASSERT_EQUAL_UINT64(1000u, g_rx.largest);
    TEST_ASSERT_EQUAL_HEX64(1u, g_rx.seen);
    TEST_ASSERT_FALSE(pn_duplicate(&g_rx, 999u));
    TEST_ASSERT_TRUE(pn_duplicate(&g_rx, 1000u));
}

void test_pn_packets_out_of_order()
{
    space_begin();
    pn_came(&g_rx, 5u);
    pn_came(&g_rx, 3u);
    pn_came(&g_rx, 6u);
    TEST_ASSERT_EQUAL_UINT64(6u, g_rx.largest);
    TEST_ASSERT_EQUAL_HEX64(0xBu, g_rx.seen); // 6, 5 and 3
    TEST_ASSERT_FALSE(pn_duplicate(&g_rx, 4u));
    TEST_ASSERT_TRUE(pn_duplicate(&g_rx, 3u));
}

// Sec 12.3: an endpoint can drop a packet that is too old to know if it came before.
void test_pn_window_edges()
{
    space_begin();
    pn_came(&g_rx, 0u);
    pn_came(&g_rx, 63u);
    TEST_ASSERT_EQUAL_HEX64(0x8000000000000001u, g_rx.seen);
    TEST_ASSERT_FALSE(pn_duplicate(&g_rx, 1u));
    pn_came(&g_rx, 64u);
    TEST_ASSERT_EQUAL_HEX64(3u, g_rx.seen);
    TEST_ASSERT_TRUE(pn_duplicate(&g_rx, 0u));
    TEST_ASSERT_FALSE(pn_duplicate(&g_rx, 1u));

    // A step of the full window leaves only the new packet.
    pn_came(&g_rx, 128u);
    TEST_ASSERT_EQUAL_HEX64(1u, g_rx.seen);
    pn_came(&g_rx, 64u); // outside of the window
    TEST_ASSERT_EQUAL_HEX64(1u, g_rx.seen);
}

void test_pn_table_has_room_until_it_is_full()
{
    space_begin();
    for (embed_u64 pn = 0u; pn < PROTOCORE_QUIC_INFLIGHT; pn++)
    {
        TEST_ASSERT_TRUE(pn_room(&g_tx));
        pn_sent(&g_tx, pn, stream(0u));
    }
    TEST_ASSERT_FALSE(pn_room(&g_tx));
    pn_sent(&g_tx, 99u, stream(7u)); // a full table does not change
    TEST_ASSERT_EQUAL_HEX32(1u, pn_waiting(&g_tx).streams);
}

void test_pn_ack_removes_only_what_it_has()
{
    space_begin();
    pn_sent(&g_tx, 0u, stream(0u));
    pn_sent(&g_tx, 1u, stream(1u));
    pn_sent(&g_tx, 2u, (QuicPnContent){.control = 4u});
    const QuicAckFrame ack = {.largest = 1u};
    const QuicPnVerdict verdict = pn_acked(&g_tx, &ack);
    TEST_ASSERT_TRUE(verdict.progress);
    TEST_ASSERT_EQUAL_HEX32(0u, verdict.lost.streams);
    TEST_ASSERT_EQUAL_HEX32(1u, pn_waiting(&g_tx).streams);
    TEST_ASSERT_EQUAL_HEX32(4u, pn_waiting(&g_tx).control);

    // The same ACK again removes nothing.
    TEST_ASSERT_FALSE(pn_acked(&g_tx, &ack).progress);
}

// Sec 19.3.1: the next range ends at smallest - gap - 2.
void test_pn_ack_ranges()
{
    space_begin();
    for (embed_u64 pn = 0u; pn < 9u; pn++)
    {
        pn_sent(&g_tx, pn, stream((embed_u32)pn)); // Explicit cast: nine bits of the mask
    }
    // 8 and 7, then 4, then 2 and 1. The packets 6, 5, 3 and 0 are not in a range.
    static const embed_u8 RANGES[4] = {1u, 0u, 0u, 1u};
    const QuicAckFrame ack = {
        .largest = 8u, .range_count = 2u, .first_range = 1u, .ranges = RANGES, .ranges_len = EMBED_SIZEOF(RANGES)};
    const QuicPnVerdict verdict = pn_acked(&g_tx, &ack);
    TEST_ASSERT_TRUE(verdict.progress);
    TEST_ASSERT_EQUAL_HEX32((1u << 5) | (1u << 3) | (1u << 0), verdict.lost.streams); // three or more before 8
    TEST_ASSERT_EQUAL_HEX32(1u << 6, pn_waiting(&g_tx).streams);
}

// What the module writes in an ACK frame, the module reads again as the same packets.
void test_pn_ranges_round_trip()
{
    space_begin();
    static const embed_u64 CAME[6] = {3u, 4u, 7u, 9u, 10u, 11u};
    for (embed_word i = 0u; i < 6u; i++)
    {
        pn_came(&g_rx, CAME[i]);
    }
    embed_u8 frame[64];
    const embed_word n =
        QuicFrame.build_ack_ranges(quic_frame_work, frame, EMBED_SIZEOF(frame), g_rx.largest, g_rx.seen);
    TEST_ASSERT_TRUE(n > 0u);
    QuicFrameHeader f;
    TEST_ASSERT_EQUAL_UINT(n, QuicFrame.parse(quic_frame_work, frame, n, &f));
    TEST_ASSERT_EQUAL_UINT64(2u, f.ack.range_count);
    for (embed_u64 pn = 0u; pn < 13u; pn++)
    {
        space_begin();
        pn_sent(&g_tx, pn, stream(0u));
        embed_bool came = EMBED_FALSE;
        for (embed_word i = 0u; i < 6u; i++)
        {
            came = (embed_bool)(came || CAME[i] == pn);
        }
        TEST_ASSERT_EQUAL(came, pn_acked(&g_tx, &f.ack).progress);
    }
}

void test_pn_loss_needs_three_later_packets()
{
    space_begin();
    pn_sent(&g_tx, 0u, stream(0u));
    QuicAckFrame ack = {.largest = 2u};
    TEST_ASSERT_EQUAL_HEX32(0u, pn_acked(&g_tx, &ack).lost.streams);
    TEST_ASSERT_EQUAL_HEX32(1u, pn_waiting(&g_tx).streams);
    ack.largest = 3u;
    TEST_ASSERT_EQUAL_HEX32(1u, pn_acked(&g_tx, &ack).lost.streams);
    TEST_ASSERT_EQUAL_HEX32(0u, pn_waiting(&g_tx).streams);
}

void test_pn_lose_and_forget()
{
    space_begin();
    pn_sent(&g_tx, 0u, (QuicPnContent){.streams = 3u, .control = 1u});
    pn_sent(&g_tx, 1u, (QuicPnContent){.streams = 1u});
    pn_forget(&g_tx, (QuicPnContent){.streams = 1u});
    const QuicPnContent left = pn_lose(&g_tx);
    TEST_ASSERT_EQUAL_HEX32(2u, left.streams);
    TEST_ASSERT_EQUAL_HEX32(1u, left.control);
    TEST_ASSERT_EQUAL_HEX32(0u, pn_waiting(&g_tx).streams | pn_waiting(&g_tx).control);
}

// The bytes that the buffer of stream @p id takes now.
static embed_word room_of(embed_u64 id)
{
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = id;
    QuicConn.stream_room(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    return QuicConnV.n;
}

// An answer can be larger than the buffer of its stream. The bytes that the client has leave the buffer, and the offset
// of the next byte goes on (RFC 9000 sec 2.2).
void test_quic_conn_an_answer_larger_than_its_buffer(void)
{
    static char part[PROTOCORE_QUIC_STREAM_TX];
    embed_u64 pn = 1;
    embed_u64 want = 0;
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    QuicStream *const st = entry_of(0);
    TEST_ASSERT_NOT_NULL(st);
    st->tx_limit = 0xFFFFFFFFu;
    g_qc.tx_limit = 0xFFFFFFFFu;
    for (unsigned round = 0u; round < 4u; round++)
    {
        TEST_ASSERT_EQUAL_UINT(PROTOCORE_QUIC_STREAM_TX, room_of(0));
        EMBED_CALL(memor.set, MemoriaCfg, .dst = part, .val = (embed_u8)('a' + round), .bytes = EMBED_SIZEOF(part));
        TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(part),
                               queue_stream(0, part, EMBED_SIZEOF(part), (embed_bool)(round == 3u)));
        TEST_ASSERT_EQUAL_UINT(0, queue_stream(0, part, 1, EMBED_FALSE));
        embed_word got = 0u;
        while (got < EMBED_SIZEOF(part))
        {
            QuicFrameHeader f;
            TEST_ASSERT_TRUE(send_app() > 0);
            TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
            TEST_ASSERT_EQUAL_UINT64(want, f.stream.offset);
            TEST_ASSERT_EQUAL_HEX8('a' + round, f.stream.data[0]);
            got += (embed_word)f.stream.length; // explicit cast: one datagram bounds the length
            want += f.stream.length;
        }
        if (round < 3u)
        {
            TEST_ASSERT_EQUAL_UINT(0, room_of(0)); // the client did not acknowledge the bytes
        }
        recv_ack(pn++, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 2);
    }
    TEST_ASSERT_EQUAL_UINT64(4u * EMBED_SIZEOF(part), g_qc.tx_total);
    TEST_ASSERT_EQUAL_UINT(1, g_closed_count);
}

// A loss after the buffer moved sends the bytes again from the first one that the buffer has.
void test_quic_conn_a_loss_after_the_buffer_moved(void)
{
    QuicFrameHeader f;
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(3, queue_stream(0, "abc", 3, EMBED_FALSE));
    TEST_ASSERT_TRUE(send_app() > 0);
    recv_ack(1, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    // One part is out, and one is behind it in the buffer, when the first ACK comes.
    TEST_ASSERT_EQUAL_UINT(2, queue_stream(0, "de", 2, EMBED_FALSE));
    QuicStream *const st = entry_of(0);
    TEST_ASSERT_NOT_NULL(st);
    TEST_ASSERT_EQUAL_UINT64(3, st->tx_base);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.timeout_args.now_ms = 1000 + PROTOCORE_QUIC_PTO_MS + 1;
    QuicConn.on_timeout(g_qc_ctx);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT64(3, f.stream.offset);
    TEST_ASSERT_EQUAL_UINT8_ARRAY("de", f.stream.data, 2);
    TEST_ASSERT_EQUAL_UINT64(5, g_qc.tx_total); // a byte counts one time against the limit
    recv_ack(2, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);

    // The limit of the stream stops a part of the next bytes. The buffer then moves the rest to its start.
    st->tx_limit = 7;
    TEST_ASSERT_EQUAL_UINT(4, queue_stream(0, "fghi", 4, EMBED_FALSE));
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT64(5, f.stream.offset);
    TEST_ASSERT_EQUAL_UINT64(2, f.stream.length);
    recv_ack(3, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_QUIC_STREAM_TX - 2u, room_of(0));
    TEST_ASSERT_EQUAL_UINT8_ARRAY("hi", st->tx, 2);
    TEST_ASSERT_EQUAL_UINT(0, send_app());
}

// RFC 9000 sec 3.1 and 4.5: the server ends its side with a RESET_STREAM. The final size has each byte that went out.
void test_quic_conn_the_server_resets_its_answer(void)
{
    QuicFrameHeader f;
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(3, queue_stream(0, "abc", 3, EMBED_FALSE));
    TEST_ASSERT_TRUE(send_app() > 0);
    recv_ack(1, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_EQUAL_UINT(2, queue_stream(0, "de", 2, EMBED_FALSE));
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_stop_args.stream_id = 0;
    QuicConnV.stream_stop_args.error_code = 0x102;
    QuicConn.stream_reset(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_RESET_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT64(0x102, f.stream_ctl.value);
    TEST_ASSERT_EQUAL_UINT64(5, f.stream_ctl.size);

    QuicConnV.stream_send_args.stream_id = 0;
    QuicConn.stream_room(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);
}

// A stream that is not there, or that has its end, has no room and takes no reset.
void test_quic_conn_an_ended_stream_has_no_room(void)
{
    open_app();
    recv_stream(0, 0, 0, "GET", 3, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(2, queue_stream(0, "OK", 2, EMBED_TRUE));
    const embed_u64 ids[2] = {0, 400};
    for (embed_word i = 0u; i < 2u; i++)
    {
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.stream_send_args.stream_id = ids[i];
        QuicConn.stream_room(g_qc_ctx);
        TEST_ASSERT_FALSE(QuicConnV.ok);
        QuicConnV.stream_stop_args.stream_id = ids[i];
        QuicConn.stream_reset(g_qc_ctx);
        TEST_ASSERT_FALSE(QuicConnV.ok);
    }
    recv_stream(1, 4, 0, "GET", 3, EMBED_TRUE);
    g_qc.closed = EMBED_TRUE;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.stream_send_args.stream_id = 4;
    QuicConn.stream_room(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    QuicConn.stream_room(EMBED_NULL);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    QuicConn.stream_reset(EMBED_NULL);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

// RFC 9000 sec 7.3: the initial_source_connection_id of the client is the Source Connection ID of its Initial packets.
// Another value closes the connection with TRANSPORT_PARAMETER_ERROR (sec 20.1).
void test_quic_conn_refuses_a_wrong_source_connection_id()
{
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    g_scid_fault = 1u;
    feed_client_initial(&g_qc, &cb, &init, ch, &ch_len);
    g_scid_fault = 0u;
    assert_refused(PROTOCORE_QUIC_ERR_PARAMETER);
}

// RFC 9000 sec 19.19: a CONNECTION_CLOSE of the application has the type 0x1d, and it has the code of the application.
void test_quic_conn_close_of_the_application()
{
    open_app();
    QuicConnV.close_args.error_code = 0x0102;
    QuicConn.close_app(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    TEST_ASSERT_TRUE(send_app() > 0);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_CONNECTION_CLOSE_APP, &f));
    TEST_ASSERT_EQUAL_UINT64(0x0102, f.close.error_code);
    QuicConn.close_app(EMBED_NULL);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

// RFC 9000 sec 10.2.3: before the 1-RTT keys, a close of the application goes as a transport close. It has the code
// APPLICATION_ERROR, and it does not show the code of the application.
void test_quic_conn_close_of_the_application_before_the_keys()
{
    fill();
    init_conn(&g_qc, EMBED_NULL);
    QuicConnV.close_args.error_code = 0x0102;
    QuicConn.close_app(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);
    assert_refused(QUIC_ERR_APPLICATION);
    TEST_ASSERT_FALSE(g_qc.close_is_app);
}

// A connection owns the ID that it chose and the ID that the client used first. An ID of another length or with other
// octets belongs to another connection.
void test_quic_conn_owns_its_two_ids()
{
    fill();
    init_conn(&g_qc, EMBED_NULL);
    embed_u8 other[EMBED_SIZEOF(ODCID)] = {0};
    const embed_u8 *const ids[5] = {SERVER_SCID, ODCID, other, other, other};
    static const embed_u8 LENGTHS[5] = {EMBED_SIZEOF(SERVER_SCID), EMBED_SIZEOF(ODCID), EMBED_SIZEOF(SERVER_SCID),
                                        EMBED_SIZEOF(ODCID), 5};
    for (embed_word i = 0; i < 5u; i++)
    {
        QuicConnV.owns_args.dcid = ids[i];
        QuicConnV.owns_args.dcid_len = LENGTHS[i];
        QuicConn.owns(g_qc_ctx);
        TEST_ASSERT_EQUAL(i < 2u, QuicConnV.ok);
    }
}

// ---------------------------------------------------------------------------
// Key update (RFC 9001 sec 6)
// ---------------------------------------------------------------------------

static const embed_u8 PING_FRAME[1] = {QUIC_FT_PING};

// Move @p secret and @p keys by the rule of sec 6.1, with HKDF itself. The header protection key does not change.
static void keys_move(embed_u8 *secret, QuicPacketKeys *keys)
{
    static embed_u8 work[IDEMIP_HKDF_WORK_BYTES] __attribute__((aligned(8)));
    embed_u8 next[32];
    embed_u8 header_key[EMBED_SIZEOF(keys->header_key)];
    const HkdfLabel terms = {.secret = secret, .prefix = "tls13 ", .label = "quic ku"};
    TEST_ASSERT_TRUE(hkdf.expand_label(work, 32u, &terms, next, 32u));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = secret, .src = next, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = header_key, .src = keys->header_key, .bytes = EMBED_SIZEOF(header_key));
    QuicCrypto.keys_from_secret(quic_crypto_work, tw, next, keys);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = keys->header_key, .src = header_key, .bytes = EMBED_SIZEOF(header_key));
}

static void time_is(embed_u32 now_ms)
{
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = now_ms;
    QuicConn.on_timeout(g_qc_ctx);
}

// The engine answers the PING of packet @p pn with an ACK of it, under the keys of @p phase.
static void ping_gets_ack(embed_u64 pn, embed_u8 phase)
{
    QuicFrameHeader f;
    recv_app(pn, PING_FRAME, 1u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT8(phase, g_phase_seen);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_ACK, &f));
    TEST_ASSERT_TRUE(f.ack.largest >= pn);
}

// RFC 9001 sec 6.2: a packet that opens with the next keys is a key update, and the ACK of it has the new write keys.
// Sec 6.5: a late packet with the old keys opens for a time. After that time, the client can update one more time.
void test_rfc9001_s6_2_the_server_follows_a_key_update()
{
    open_app();
    while (send_app() > 0u)
    {
    }
    ping_gets_ack(10u, 0u);
    const QuicPacketKeys old = g_apc;
    embed_u32 now = 1000u;
    for (embed_u8 turn = 1u; turn <= 3u; turn++)
    {
        const embed_u64 first = 10u + 10u * turn;
        keys_move(g_client_secret, &g_apc);
        keys_move(g_server_secret, &g_aps);
        g_phase ^= 1u;
        ping_gets_ack(first, g_phase);
        ping_gets_ack(first + 1u, g_phase);
        if (turn == 1u)
        {
            const QuicPacketKeys current = g_apc;
            g_apc = old;
            g_phase = 0u;
            recv_app(first - 1u, PING_FRAME, 1u);
            TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_APP].ack_eliciting_rx);
            g_apc = current;
            g_phase = 1u;
            TEST_ASSERT_TRUE(send_app() > 0u);
        }
        time_is(now);
        time_is(now + 3u * PROTOCORE_QUIC_PTO_MS - 1u);
        TEST_ASSERT_TRUE(g_qc.phase_old);
        time_is(now + 3u * PROTOCORE_QUIC_PTO_MS);
        TEST_ASSERT_FALSE(g_qc.phase_old);
        now += 10u * PROTOCORE_QUIC_PTO_MS;
    }
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(0u, g_qc.open_failed);
}

// RFC 9001 sec 6.4: old keys on a packet that is later than one with new keys are a KEY_UPDATE_ERROR.
void test_rfc9001_s6_4_old_keys_on_a_later_packet_close_the_connection()
{
    open_app();
    const QuicPacketKeys old = g_apc;
    keys_move(g_client_secret, &g_apc);
    g_phase = 1u;
    recv_app(20u, PING_FRAME, 1u);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    g_apc = old;
    g_phase = 0u;
    recv_app(21u, PING_FRAME, 1u);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(PROTOCORE_QUIC_ERR_KEY_UPDATE, g_qc.close_error);
}

// Put the start of the key phase so that the write key sealed @p packets packets.
static void sealed_packets(embed_u64 packets)
{
    g_qc.phase_tx_pn = g_qc.space[QUIC_ENC_APP].next_pn - packets;
}

// RFC 9001 sec 6.6: an endpoint updates its write key before the limit of 2^23 packets. Sec 6.1: it keeps the old keys
// of the client until a packet with the new keys came.
void test_rfc9001_s6_6_the_server_updates_before_the_limit()
{
    open_app();
    while (send_app() > 0u)
    {
    }
    ping_gets_ack(10u, 0u);
    const embed_u64 last = g_qc.space[QUIC_ENC_APP].next_pn - 1u;
    recv_ack(11u, last, 0u);
    sealed_packets(0x400000u - 1u);
    ping_gets_ack(12u, 0u);
    keys_move(g_server_secret, &g_aps);
    ping_gets_ack(13u, 1u); // The client still has the old phase.
    time_is(1000u);
    time_is(1000u + 100u * PROTOCORE_QUIC_PTO_MS);
    TEST_ASSERT_TRUE(g_qc.phase_old);
    ping_gets_ack(14u, 1u);
    keys_move(g_client_secret, &g_apc);
    g_phase = 1u;
    ping_gets_ack(15u, 1u);
    TEST_ASSERT_EQUAL_UINT64(15u, g_qc.phase_rx_pn);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// RFC 9001 sec 6.6: with no ACK in this phase, no update is possible (sec 6.1). The connection then closes with
// AEAD_LIMIT_REACHED, and the key seals no packet past its limit.
void test_rfc9001_s6_6_a_connection_that_cannot_update_closes()
{
    open_app();
    while (send_app() > 0u)
    {
    }
    ping_gets_ack(10u, 0u);
    g_qc.phase_old = EMBED_TRUE;
    sealed_packets(0x800000u - 16u);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_CONNECTION_CLOSE, &f));
    TEST_ASSERT_EQUAL_UINT64(PROTOCORE_QUIC_ERR_AEAD_LIMIT, g_qc.close_error);
    TEST_ASSERT_TRUE(g_qc.closed);

    open_app();
    g_qc.phase_old = EMBED_TRUE;
    sealed_packets(0x800000u);
    TEST_ASSERT_EQUAL_size_t(0u, send_app());

    open_app();
    while (send_app() > 0u)
    {
    }
    sealed_packets(0x400000u);
    g_qc.space[QUIC_ENC_APP].next_pn += 0x400000u;
    g_qc.phase_tx_pn += 0x400000u; // No packet of the phase has an ACK.
    recv_app(10u, PING_FRAME, 1u);
    QuicConnV.bind.b = g_qc_b;
    static embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_NOT_EQUAL(0u, QuicConnV.n);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.tls.key_phase);
}

// RFC 9001 sec 6.6: more than 2^52 packets that do not open end the connection with AEAD_LIMIT_REACHED.
void test_rfc9001_s6_6_too_many_forged_packets_close_the_connection()
{
    open_app();
    QuicPacketKeys forged = g_apc;
    forged.iv[0] ^= 1u;
    const QuicPacketKeys good = g_apc;
    g_apc = forged;
    g_qc.open_failed = 0xFFFFFFFFFFFFFull;
    recv_app(10u, PING_FRAME, 1u);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    recv_app(10u, PING_FRAME, 1u);
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(PROTOCORE_QUIC_ERR_AEAD_LIMIT, g_qc.close_error);
    g_apc = good;
}

// RFC 9001 sec 5.4.2: the header protection needs a sample of 16 bytes behind the longest packet number. The engine
// drops a 1-RTT packet that is too short for it, and the connection goes on.
void test_rfc9001_s5_4_2_a_packet_too_short_for_the_sample_is_dropped()
{
    embed_u8 dg[1u + EMBED_SIZEOF(SERVER_SCID) + 19u] = {0x40};
    open_app();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dg + 1, .src = SERVER_SCID, .bytes = EMBED_SIZEOF(SERVER_SCID));
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = EMBED_SIZEOF(dg);
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT64(1u, g_qc.open_failed);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    recv_app(10u, PING_FRAME, 1u);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_APP].ack_eliciting_rx);
}
