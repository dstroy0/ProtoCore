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
static struct
{
    EMBED_ALIGN(MMGR_ALIGN_BYTES) embed_u8 ctx[PROTOCORE_QUIC_CONN_CTX_BORROW];
} g_second;
static embed_u8 g_qc2_b[PROTOCORE_QUIC_CONN_BORROW];

// The connection each span holds, named as the suite already names it.
#define g_qc (*QUIC_CTX(g_qc_ctx))
#define g_qc2 (*QUIC_CTX(g_second.ctx))

// The outcome of the last call of the AEAD.
static embed_bool g_aead_ok;

// The byte span that goes with the context span of a connection. A helper gets the context, and it must bind both.
static embed_u8 *qc_span(const QuicConnCtx *qc)
{
    return (qc == QUIC_CTX(g_second.ctx)) ? g_qc2_b : g_qc_b;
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

// A time that is longer than the first Probe Timeout (RFC 9002 sec 6.2.2 gives a second to it).
#define LONG_MS 1100u

// The address of the client, and one more for a client that moves.
static const QuicPeer HOME = {.ip = "192.0.2.1", .port = 5000u};
static QuicPeer g_away;

// The largest packet number of the server that the client has. A packet number has only its low octets on the wire.
static embed_u64 g_client_largest;

// The data of a path test. Each call gives other octets.
static embed_u8 g_drawn;
static embed_bool g_no_random;

static embed_bool draw(embed_u8 *out, embed_word len)
{
    g_drawn++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = g_drawn, .bytes = len);
    return (embed_bool)!g_no_random;
}

void setUp()
{
    g_away = (QuicPeer){.ip = "192.0.2.7", .port = 6000u};
    g_drawn = 0u;
    g_no_random = EMBED_FALSE;
    QuicConnV.init_args.peer = &HOME;
    QuicConnV.init_args.draw = draw;
    QuicConnV.timeout_args.now_ms = 0u;
    QuicConnV.recv_args.peer = &HOME;
    g_client_largest = 0u;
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
    embed_word quic_crypto_n = QuicCrypto.packet_unprotect(quic_crypto_work, work, 1 + dcl, len - (1 + dcl),
                                                           g_client_largest, keys, EMBED_FALSE, plain, &pn);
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

// Take one datagram of any level from the engine. Returns its length.
static embed_word send_any(void)
{
    static embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = out;
    QuicConnV.send_args.cap = EMBED_SIZEOF(out);
    QuicConn.send(g_qc_ctx);
    return QuicConnV.n;
}

static void time_is(embed_u32 now_ms)
{
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = now_ms;
    QuicConn.on_timeout(g_qc_ctx);
}

// Acknowledge the first 1-RTT packet, which has the HANDSHAKE_DONE frame.
static void recv_first_ack(embed_u64 pn)
{
    recv_ack(pn, 0u, 0u);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_APP].largest_acked >= 0);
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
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
    embed_u8 idg[1500];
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
            embed_word parsed_n = QuicFrame.parse(quic_frame_work, plain + fo, p2 - fo, &f);
            embed_word n = parsed_n;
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

    // The client has the first 1-RTT packet, which has the HANDSHAKE_DONE frame. The answer is then the oldest one.
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, sfr, EMBED_SIZEOF(sfr), 0, 0, 0);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = sfr + quic_frame_n, .val = 0, .bytes = 20);
    QuicConnV.recv_args.len = build_short(s1, EMBED_SIZEOF(s1), SERVER_SCID, EMBED_SIZEOF(SERVER_SCID), 1,
                                          &ap_client_keys, sfr, quic_frame_n + 20u);
    QuicConnV.recv_args.datagram = s1;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.ok);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 5000;
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 5000 + LONG_MS + 1;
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
            embed_word parsed_n = QuicFrame.parse(quic_frame_work, plain + fo, p2 - fo, &f);
            embed_word n = parsed_n;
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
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
    QuicConnV.timeout_args.now_ms = 998; // the first Probe Timeout is 999 ms
    QuicConn.on_timeout(g_qc_ctx);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.send_args.out = sdg;
    QuicConnV.send_args.cap = EMBED_SIZEOF(sdg);
    QuicConn.send(g_qc_ctx);
    TEST_ASSERT_EQUAL_UINT(0, QuicConnV.n);

    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000 + LONG_MS + 1;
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
    g_qc.space[QUIC_ENC_HANDSHAKE].tx = (QuicPnTx){.sent = {{.pn = 0u}}};
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.timeout_args.now_ms = 1000 + 10 * LONG_MS;
    QuicConn.on_timeout(g_qc_ctx);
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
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
    embed_u8 bdg[1500];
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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];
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
    embed_u8 fr[32], dg[1500];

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
    embed_u8 dg2[1500];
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
    embed_u8 dg[1500];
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

// RFC 9000 sec 17.2: the Length field has up to 62 bits. A sum with a length near 2^32 is small in a word of 32 bits.
// The server must not read past the datagram, and it drops the packet. The same applies to the length of a token.
void test_quic_recv_lengths_past_a_word()
{
    static const embed_u64 LENGTHS[6] = {0xFFFFFFFFull,  0xFFFFFFF0ull,  0xFFFFFFE0ull,
                                         0x100000000ull, 0x1FFFFFFF0ull, 0x3FFFFFFFFFFFFFFFull};
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    embed_u8 dg[1500];
    const embed_word hn =
        QuicPacket.build_long_header(quic_packet_work, dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, QUIC_VERSION_1, ODCID,
                                     EMBED_SIZEOF(ODCID), CLIENT_SCID, EMBED_SIZEOF(CLIENT_SCID), 1);
    for (embed_word i = 0u; i < 12u; i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = dg + hn, .val = 0u, .bytes = EMBED_SIZEOF(dg) - hn);
        // The first six are in the Length field, behind an empty token. The others are the length of the token.
        const embed_word at = hn + (i < 6u ? 1u : 0u);
        (void)QuicVarint.encode(quic_varint_work, dg + at, EMBED_SIZEOF(dg) - at, LENGTHS[i % 6u]);
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.recv_args.datagram = dg;
        QuicConnV.recv_args.len = 1200u;
        QuicConn.recv(g_qc_ctx);
        TEST_ASSERT_FALSE(QuicConnV.ok);
    }
}

// RFC 9000 sec 14.1: "A server MUST discard an Initial packet that is carried in a UDP datagram with a payload that is
// smaller than the smallest allowed maximum datagram size of 1200 bytes."
void test_s14_1_an_initial_in_a_small_datagram_has_no_effect()
{
    g_small_initial = EMBED_TRUE;
    fill();
    QuicConnCallbacks cb = {on_stream_data, on_hs_done, EMBED_NULL};
    init_conn(&g_qc, &cb);
    QuicInitialSecrets init;
    QuicCrypto.derive_initial_secrets(quic_crypto_work, tw, ODCID, EMBED_SIZEOF(ODCID), &init);
    embed_u8 frames[64];
    const embed_word fl = QuicFrame.build_connection_close(quic_frame_work, frames, EMBED_SIZEOF(frames), EMBED_FALSE,
                                                           0, 0, EMBED_NULL, 0);
    embed_u8 dg[1500] = {0u};
    const embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                     EMBED_SIZEOF(CLIENT_SCID), 0, &init.client, frames, fl);
    g_small_initial = EMBED_FALSE;
    TEST_ASSERT_TRUE(dl < 200u); // zeros follow it in the datagram
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = 1199u; // one octet below
    QuicConn.recv(g_qc_ctx);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.closed);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.len = 1200u;
    QuicConn.recv(g_qc_ctx);
    QuicConn.is_closed(g_qc_ctx);
    TEST_ASSERT_TRUE(QuicConnV.closed);
}

// Sends the first flight with datagrams of @p cap octets at most, and gives the count of its octets.
static embed_word first_flight(embed_word cap)
{
    embed_word sent = 0u;
    static embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    embed_bool more = EMBED_TRUE;
    while (more)
    {
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.send_args.out = out;
        QuicConnV.send_args.cap = cap;
        QuicConn.send(g_qc_ctx);
        more = (embed_bool)(QuicConnV.n != 0u);
        if (more && (out[0] & 0xF0u) == 0xC0u)
        {
            // Sec 14.1: "a server MUST expand the payload of all UDP datagrams carrying ack-eliciting Initial packets"
            TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, QuicConnV.n);
        }
        sent += QuicConnV.n;
    }
    return sent;
}

// Sec 14.1 and sec 8.1: each datagram with the ServerHello has 1200 octets, for each size that the caller permits. The
// flight stays below three times the octets of the client.
void test_s14_1_the_first_flight_has_whole_datagrams()
{
    for (embed_word cap = 1200u; cap <= PROTOCORE_QUIC_MAX_DATAGRAM; cap += 25u)
    {
        fill();
        QuicInitialSecrets init;
        embed_u8 ch[1024];
        embed_word ch_len = 0u;
        feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
        const embed_u64 came = g_qc.path[0].came;
        TEST_ASSERT_TRUE(came >= 1200u);
        TEST_ASSERT_TRUE(first_flight(cap) <= 3u * came);
    }
}

// Sec 8.1: a server sends no more than three times the octets that came from an address with no check. The last
// datagram has the rest of that budget at most.
void test_s8_1_the_flight_stops_at_three_times_the_octets()
{
    fill();
    QuicInitialSecrets init;
    embed_u8 ch[1024];
    embed_word ch_len = 0u;
    feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
    g_qc.path[0].came = 100u; // the budget is 300 octets
    embed_word sent = 0u;
    static embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
    for (unsigned turn = 0u; turn < 8u; turn++)
    {
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.send_args.out = out;
        QuicConnV.send_args.cap = EMBED_SIZEOF(out);
        QuicConn.send(g_qc_ctx);
        sent += QuicConnV.n;
    }
    TEST_ASSERT_TRUE(sent > 0u);
    TEST_ASSERT_TRUE(sent <= 300u);
}

// Sec 19.16: no connection ID of this server can retire. Sec 19.15: a client with an empty ID gives no new one.
void test_s19_16_a_retired_id_closes_the_connection()
{
    static const embed_u8 RETIRE[2] = {QUIC_FT_RETIRE_CONNECTION_ID, 0x00};
    open_app();
    recv_app(0, RETIRE, EMBED_SIZEOF(RETIRE));
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
}

void test_s19_15_a_new_id_from_a_client_with_an_empty_one()
{
    embed_u8 fresh[4 + 8 + 16] = {QUIC_FT_NEW_CONNECTION_ID, 0x01, 0x00, 0x08};
    open_app();
    recv_app(0, fresh, EMBED_SIZEOF(fresh)); // the client has an ID, and thus it can give another one
    TEST_ASSERT_FALSE(g_qc.close_queued);
    g_qc.dcid_len = 0u;
    recv_app(1, fresh, EMBED_SIZEOF(fresh));
    TEST_ASSERT_TRUE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT64(QUIC_ERR_PROTOCOL_VIOLATION, g_qc.close_error);
}

// Sec 4.5: the final size of a RESET_STREAM frame counts against the limit of the stream.
void test_s4_5_a_final_size_past_the_limit_of_the_stream()
{
    embed_u8 frame[32];
    open_app();
    const embed_word len =
        QuicFrame.build_reset_stream(quic_frame_work, frame, EMBED_SIZEOF(frame), 0u, 0u, g_qc.rx_bidi_limit + 1u);
    recv_app(0, frame, len);
    assert_refused(QUIC_ERR_FLOW_CONTROL);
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
    embed_u8 fr[32], dg[1500];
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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];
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

    // The Initial packet of the client: the ClientHello with its transport parameters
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
    embed_u8 dg[1500];
    embed_word dl = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                               peer_scid_len, 0, &init->client, frames, fl);
    QuicConnV.bind.b = qc_span(qc);
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = dl;
    QuicConn.recv(QUIC_SPAN(qc));

    // The ServerHello comes back in an Initial packet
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

    // The handshake keys come from the shared secret and the transcript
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
    // The rest of the flight, under the handshake keys, and the application keys after it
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

    // The client acknowledges the flight, and it sends its Finished
    embed_u8 ifr[64];
    quic_frame_n = QuicFrame.build_ack(quic_frame_work, ifr, EMBED_SIZEOF(ifr), 0, 0, 0);
    embed_word ifl = quic_frame_n;
    embed_u8 idg[1500];
    embed_word idl = build_long(idg, EMBED_SIZEOF(idg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                peer_scid_len, 1, &init->client, ifr, ifl);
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
                                CLIENT_SCID, peer_scid_len, 0, &hs_client_keys, hfr, hfl);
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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];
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
    QuicConn.is_established(g_second.ctx);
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
    recv_first_ack(3);
    time_is(LONG_MS);
    TEST_ASSERT_TRUE(send_app() > 0);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_RESET_STREAM, &f));
    TEST_ASSERT_FALSE(sent_frame(QUIC_FT_STREAM, &f));
    recv_ack(4, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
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

    // The entries are free when the client has the data, and it can then open more requests.
    recv_ack(0, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0);
    TEST_ASSERT_NULL(entry_of(3));
    TEST_ASSERT_NULL(entry_of(7));
    TEST_ASSERT_NULL(entry_of(11));
    TEST_ASSERT_EQUAL_UINT(0, g_closed_count);
    TEST_ASSERT_EQUAL_UINT64(before + 3u, g_qc.bidi.limit);

    // RFC 9114 sec 6.2.1: the stream is still open. The application learns that the client ended it.
    embed_u8 fr[32];
    recv_app(1, fr, QuicFrame.build_stop_sending(quic_frame_work, fr, EMBED_SIZEOF(fr), 7, 1));
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT(1, g_closed_count);
    TEST_ASSERT_EQUAL_UINT64(7, g_closed_id);
    // RFC 9000 sec 19.5: this server did not open the next one.
    recv_app(2, fr, QuicFrame.build_stop_sending(quic_frame_work, fr, EMBED_SIZEOF(fr), 15, 1));
    assert_refused(PROTOCORE_QUIC_ERR_STREAM_STATE);
    TEST_ASSERT_EQUAL_UINT(1, g_closed_count);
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

// Give the engine a packet from another address. A large one has 1200 octets or more.
static void recv_away(embed_u64 pn, const embed_u8 *frames, embed_word len, embed_bool large)
{
    static embed_u8 whole[1180];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = whole, .val = 0u, .bytes = EMBED_SIZEOF(whole));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole, .src = frames, .bytes = len);
    QuicConnV.recv_args.peer = &g_away;
    recv_app(pn, whole, large ? EMBED_SIZEOF(whole) : len);
    QuicConnV.recv_args.peer = &HOME;
}

// Take each datagram that waits, and count the ones for the address @p peer. The data of its last question goes to
// @p asked, and the size of that datagram is the result. 0: no question.
static embed_word questions(const QuicPeer *peer, embed_u8 asked[8])
{
    embed_word size = 0u;
    QuicFrameHeader f;
    for (embed_word n = send_app(); n > 0u; n = send_app())
    {
        if (QuicConnV.peer->port == peer->port && sent_frame(QUIC_FT_PATH_CHALLENGE, &f))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = asked, .src = f.path.data, .bytes = 8u);
            size = n;
        }
    }
    return size;
}

// Answer a question of the engine, from one of the two addresses.
static void answer(embed_u64 pn, const embed_u8 asked[8], embed_bool away)
{
    embed_u8 frame[9];
    (void)QuicFrame.build_path_response(quic_frame_work, frame, EMBED_SIZEOF(frame), asked);
    if (away)
    {
        recv_away(pn, frame, EMBED_SIZEOF(frame), EMBED_FALSE);
        return;
    }
    recv_app(pn, frame, EMBED_SIZEOF(frame));
}

static const embed_u8 PING_ALONE[1] = {QUIC_FT_PING};

// Sec 9.3: "it MUST send subsequent packets to the new peer address and MUST initiate path validation". Sec 9.3.3: the
// address before it gets a question also. Sec 8.2.1: a datagram with a question has 1200 octets.
void test_s9_3_the_connection_follows_its_client()
{
    embed_u8 here[8];
    embed_u8 there[8];
    QuicFrameHeader f;
    open_app();
    recv_away(0, PING_ALONE, 1u, EMBED_TRUE);

    TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, send_app()); // the question to the address before
    TEST_ASSERT_EQUAL_UINT16(HOME.port, QuicConnV.peer->port);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PATH_CHALLENGE, &f));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = here, .src = f.path.data, .bytes = 8u);
    TEST_ASSERT_FALSE(sent_frame(QUIC_FT_ACK, &f)); // sec 9: only probing frames go there
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, questions(&g_away, there));
    TEST_ASSERT_FALSE(protocore_octets_eq(here, there, 8u));
    TEST_ASSERT_FALSE(g_qc.path[1].proven);

    answer(1, there, EMBED_TRUE);
    TEST_ASSERT_TRUE(g_qc.path[1].proven);
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_good);
    TEST_ASSERT_FALSE(g_qc.path[1].test);
    TEST_ASSERT_TRUE(g_qc.path[0].test);
    (void)queue_stream(0, "data", 4u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_STRING(g_away.ip, QuicConnV.peer->ip);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));

    // The client goes back, and that address has no need of a second test.
    recv_app(2, PING_ALONE, 1u);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.path_now);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.path_good);
    TEST_ASSERT_TRUE(g_qc.path[1].test);
}

// Sec 9.3.1 and sec 8.2.1: an address with no proof gets three times the octets that came from it. Its first question
// is then small, and the answer brings a second one of 1200 octets.
void test_s8_2_1_a_small_question_brings_a_large_one()
{
    embed_u8 asked[8];
    open_app();
    recv_away(0, PING_ALONE, 1u, EMBED_FALSE);
    const embed_u64 came = g_qc.path[1].came;
    (void)queue_stream(0, "a text that has more octets than the limit of the address lets out in one datagram", 82u,
                       EMBED_FALSE);
    TEST_ASSERT_TRUE(questions(&g_away, asked) > 0u);
    TEST_ASSERT_TRUE(g_qc.path[1].went <= 3u * came);

    answer(1, asked, EMBED_FALSE); // sec 8.2.3: an answer on another path counts also
    TEST_ASSERT_TRUE(g_qc.path[1].proven);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.path_good);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, questions(&g_away, asked));
    answer(2, asked, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_good);
    TEST_ASSERT_FALSE(g_qc.path[1].test);
}

// Sec 9.3.2: "an endpoint MUST revert to using the last validated peer address when validation of a new peer address
// fails". The test has two questions with other data, and it ends after three Probe Timeouts.
void test_s9_3_2_a_false_address_does_not_keep_the_connection()
{
    embed_u8 first[8];
    embed_u8 second[8];
    open_app();
    recv_away(0, PING_ALONE, 1u, EMBED_TRUE);
    TEST_ASSERT_TRUE(questions(&g_away, first) > 0u);
    time_is(1000u);
    TEST_ASSERT_EQUAL_UINT(0u, questions(&g_away, second));
    time_is(1998u);
    TEST_ASSERT_EQUAL_UINT(0u, questions(&g_away, second));
    time_is(1999u);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, questions(&g_away, second));
    TEST_ASSERT_FALSE(protocore_octets_eq(first, second, 8u));
    time_is(3996u);
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_now);
    time_is(3997u);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.path_now);
    answer(1, first, EMBED_FALSE); // too late
    TEST_ASSERT_FALSE(g_qc.path[1].proven);
    (void)queue_stream(0, "data", 4u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT16(HOME.port, QuicConnV.peer->port);
}

// The answer to the first question counts after the second one went out. Other data does not count.
void test_s8_2_3_the_answer_to_each_question_counts()
{
    static const embed_u8 WRONG[8] = {0xEE};
    embed_u8 first[8];
    embed_u8 second[8];
    open_app();
    recv_away(0, PING_ALONE, 1u, EMBED_TRUE);
    TEST_ASSERT_TRUE(questions(&g_away, first) > 0u);
    time_is(0u);
    time_is(1000u);
    TEST_ASSERT_TRUE(questions(&g_away, second) > 0u);
    answer(1, WRONG, EMBED_TRUE);
    TEST_ASSERT_FALSE(g_qc.path[1].proven);
    answer(2, first, EMBED_TRUE);
    TEST_ASSERT_TRUE(g_qc.path[1].proven);
}

// Sec 9.1: a packet with probing frames alone does not move the connection. Sec 8.2.2: the answer goes "on the network
// path where the PATH_CHALLENGE frame was received", in a datagram of 1200 octets.
void test_s8_2_2_a_probe_gets_its_answer_and_no_more()
{
    static const embed_u8 ASK[9] = {QUIC_FT_PATH_CHALLENGE, 1, 2, 3, 4, 5, 6, 7, 8};
    QuicFrameHeader f;
    open_app();
    recv_away(0, ASK, EMBED_SIZEOF(ASK), EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.path_now);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, send_app());
    TEST_ASSERT_EQUAL_UINT16(g_away.port, QuicConnV.peer->port);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PATH_RESPONSE, &f));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(ASK + 1, f.path.data, 8);
    TEST_ASSERT_FALSE(sent_frame(QUIC_FT_ACK, &f));
    TEST_ASSERT_TRUE(send_app() > 0u); // the ACK goes to the address in use
    TEST_ASSERT_EQUAL_UINT16(HOME.port, QuicConnV.peer->port);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_ACK, &f));

    // Sec 8.1: the answer to a small datagram stays below three times its octets.
    g_away.port++;
    recv_away(1, ASK, EMBED_SIZEOF(ASK), EMBED_FALSE);
    const embed_word small = send_app();
    TEST_ASSERT_TRUE(small > 0u && small < 200u);
    TEST_ASSERT_EQUAL_UINT16(g_away.port, QuicConnV.peer->port);

    // The answer on the path in use has 1200 octets also.
    recv_app(2, ASK, EMBED_SIZEOF(ASK));
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, send_app());
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PATH_RESPONSE, &f));
}

// Sec 9.3: "An endpoint only changes the address to which it sends packets in response to the highest-numbered
// non-probing packet."
void test_s9_3_a_late_packet_does_not_move_the_connection()
{
    open_app();
    recv_app(5, PING_ALONE, 1u);
    recv_away(3, PING_ALONE, 1u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.path_now);
    recv_away(6, PING_ALONE, 1u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_now);
}

// Sec 9: the address of a client does not change in the handshake. A packet that does not open makes no path.
void test_s9_no_path_before_its_time()
{
    fill();
    QuicInitialSecrets init;
    embed_u8 ch[1024];
    embed_word ch_len = 0u;
    feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
    static const embed_u8 NOISE[64] = {0x40, 0x51, 0x52, 0x53, 0x54, 1, 2, 3};
    QuicConnV.recv_args.peer = &g_away;
    QuicConnV.recv_args.datagram = NOISE;
    QuicConnV.recv_args.len = EMBED_SIZEOF(NOISE);
    const embed_u64 came = g_qc.path[0].came;
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    TEST_ASSERT_EQUAL_UINT64(came, g_qc.path[0].came);

    QuicConnV.recv_args.peer = &HOME;
    open_app();
    QuicConnV.recv_args.peer = &g_away;
    QuicConnV.recv_args.datagram = NOISE;
    QuicConnV.recv_args.len = EMBED_SIZEOF(NOISE);
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_FALSE(g_qc.path[1].used);
    QuicConnV.recv_args.peer = &HOME;
}

// Give the engine a NEW_CONNECTION_ID frame. Each octet of the ID is the sequence number.
static void recv_new_id(embed_u64 pn, embed_u8 sequence, embed_u8 retire)
{
    embed_u8 frame[4 + 4 + 16] = {QUIC_FT_NEW_CONNECTION_ID, sequence, retire, 4u};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame + 4, .val = sequence, .bytes = 4u);
    recv_app(pn, frame, EMBED_SIZEOF(frame));
}

// Questions of the client on two paths each get their answer on their own path.
void test_two_probes_on_two_paths()
{
    static const embed_u8 HERE[9] = {QUIC_FT_PATH_CHALLENGE, 1, 1, 1, 1, 1, 1, 1, 1};
    static const embed_u8 THERE[9] = {QUIC_FT_PATH_CHALLENGE, 2, 2, 2, 2, 2, 2, 2, 2};
    QuicFrameHeader f;
    open_app();
    recv_app(0, HERE, EMBED_SIZEOF(HERE));
    recv_away(1, THERE, EMBED_SIZEOF(THERE), EMBED_TRUE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT16(g_away.port, QuicConnV.peer->port);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PATH_RESPONSE, &f));
    TEST_ASSERT_EQUAL_UINT8(2u, f.path.data[0]);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT16(HOME.port, QuicConnV.peer->port);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PATH_RESPONSE, &f));
    TEST_ASSERT_EQUAL_UINT8(1u, f.path.data[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.answers);
}

// The client goes there and back while the tests run. Each test goes on. The answer from the address before the move
// ends its test, and it does not make that address the last good one again.
void test_a_client_that_goes_there_and_back()
{
    embed_u8 here[8];
    embed_u8 there[8];
    open_app();
    recv_away(0, PING_ALONE, 1u, EMBED_TRUE);
    recv_app(1, PING_ALONE, 1u);
    recv_away(2, PING_ALONE, 1u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_now);
    TEST_ASSERT_TRUE(g_qc.path[0].test && g_qc.path[1].test);
    QuicFrameHeader f;
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PATH_CHALLENGE, &f));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = here, .src = f.path.data, .bytes = 8u);
    TEST_ASSERT_TRUE(questions(&g_away, there) > 0u);
    answer(3, there, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_good);
    answer(4, here, EMBED_TRUE);
    TEST_ASSERT_FALSE(g_qc.path[0].test);
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_good);
}

// A client can have an empty connection ID. It has no sequence number, and it cannot get another one.
void test_a_client_with_an_empty_id()
{
    fill();
    QuicInitialSecrets init;
    complete_handshake(&g_qc, EMBED_NULL, &init, &g_apc, &g_aps, 0u);
    TEST_ASSERT_TRUE(g_qc.established);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.dcid_len);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.ids[0].len);
    recv_new_id(0, 1u, 0u);
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
}

// The client tries more addresses than the engine has entries. The ones in use and the last good one stay, and an
// answer for an address that went has no use.
void test_a_new_address_takes_the_entry_of_an_old_one()
{
    embed_u8 ask[9] = {QUIC_FT_PATH_CHALLENGE, 1};
    open_app();
    recv_away(0, PING_ALONE, 1u, EMBED_TRUE); // it moves, and the last good address is the first one
    TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_now);
    recv_app(1, ask, EMBED_SIZEOF(ask));
    g_away.port = 7000u;
    recv_away(2, ask, EMBED_SIZEOF(ask), EMBED_TRUE);
    g_away.ip[8] = '9'; // the port is the same, and the address is not
    recv_away(3, ask, EMBED_SIZEOF(ask), EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(2u, g_qc.answers);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.answer[0].path);
    TEST_ASSERT_EQUAL_UINT8(2u, g_qc.answer[1].path);
    TEST_ASSERT_EQUAL_STRING(g_away.ip, g_qc.path[2].peer.ip);
    TEST_ASSERT_TRUE(g_qc.path[0].used && g_qc.path[1].used);

    // More questions than the engine keeps have no answer.
    for (embed_u64 pn = 4u; pn < 10u; pn++)
    {
        recv_app(pn, ask, EMBED_SIZEOF(ask));
    }
    TEST_ASSERT_EQUAL_UINT8(QUIC_PATH_ANSWERS, g_qc.answers);
}

// No generator, no question. It goes out when the generator works again.
void test_a_question_needs_the_generator()
{
    embed_u8 asked[8];
    open_app();
    g_no_random = EMBED_TRUE;
    recv_away(0, PING_ALONE, 1u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(0u, questions(&g_away, asked));
    TEST_ASSERT_TRUE(g_qc.path[1].ask);
    g_no_random = EMBED_FALSE;
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(1200u, questions(&g_away, asked));
}

// An open needs the address and the generator, and a datagram needs the address that it came from.
void test_the_entries_need_an_address()
{
    open_app();
    QuicConnV.recv_args.peer = EMBED_NULL;
    recv_app(0, PING_ALONE, 1u);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    QuicConnV.init_args.peer = EMBED_NULL;
    QuicConn.init(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
    QuicConnV.init_args.peer = &HOME;
    QuicConnV.init_args.draw = EMBED_NULL;
    QuicConn.init(g_qc_ctx);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

// The sequence number in the RETIRE_CONNECTION_ID frame of the last packet, or 255.
static embed_u8 retired(void)
{
    embed_word off = 0u;
    QuicFrameHeader f;
    while (off < g_plain_len)
    {
        const embed_word n = QuicFrame.parse(quic_frame_work, g_plain + off, g_plain_len - off, &f);
        TEST_ASSERT_TRUE(n > 0u);
        if (f.type == QUIC_FT_RETIRE_CONNECTION_ID)
        {
            return g_plain[off + 1u];
        }
        off += n;
    }
    return 255u;
}

// Sec 5.1.2: "the peer MUST stop using the corresponding connection IDs and retire them with RETIRE_CONNECTION_ID
// frames". The frame goes out again after a loss, and a copy of the first frame has no effect.
void test_s5_1_2_the_client_takes_its_id_back()
{
    open_app();
    recv_new_id(0, 1u, 0u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT8(255u, retired());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(CLIENT_SCID, g_qc.dcid, 4u);

    recv_new_id(1, 2u, 1u);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, retired());
    static const embed_u8 SECOND[4] = {2u, 2u, 2u, 2u};
    TEST_ASSERT_EQUAL_UINT8_ARRAY(SECOND, QuicConnV.send_args.out + 1, 4u); // the packet goes to the new ID
    recv_new_id(2, 2u, 1u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT8(255u, retired());

    // An ACK of a packet that went out three packets later shows the loss of the frame.
    for (embed_u64 pn = 3u; pn < 5u; pn++)
    {
        recv_app(pn, PING_ALONE, 1u);
        TEST_ASSERT_TRUE(send_app() > 0u);
    }
    recv_ack(5, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, retired());
}

// Sec 19.15: an ID that the client took back before it came must get its RETIRE_CONNECTION_ID frame at once. A smaller
// value in a later frame has no effect.
void test_s19_15_an_id_that_comes_too_late()
{
    open_app();
    recv_new_id(0, 3u, 3u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, retired());
    recv_new_id(1, 1u, 0u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT8(1u, retired());
    TEST_ASSERT_EQUAL_UINT8(3u, g_qc.dcid[0]);
    recv_new_id(2, 4u, 0u);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT8(3u, g_qc.dcid[0]);
}

// Sec 5.1.1: more IDs than the limit are a CONNECTION_ID_LIMIT_ERROR.
void test_s5_1_1_too_many_ids()
{
    open_app();
    recv_new_id(0, 1u, 0u);
    recv_new_id(1, 2u, 0u);
    assert_refused(PROTOCORE_QUIC_ERR_ID_LIMIT);
}

// Sec 5.1.2: the frames that wait for an ACK have a limit, and it is two times the limit of the IDs.
void test_s5_1_2_too_many_frames_with_no_ack()
{
    open_app();
    recv_new_id(0, 9u, 9u);
    for (embed_u8 k = 1u; k < QUIC_RETIRES; k++)
    {
        recv_new_id(k, k, 0u);
        TEST_ASSERT_FALSE(g_qc.close_queued);
    }
    recv_new_id(QUIC_RETIRES, QUIC_RETIRES, 0u);
    assert_refused(PROTOCORE_QUIC_ERR_ID_LIMIT);
}

// Sec 10.2.2: "an endpoint in the draining state MUST NOT send any packets".
void test_s10_2_2_nothing_goes_out_after_the_close_of_the_client()
{
    embed_u8 frame[16];
    open_app();
    (void)queue_stream(0, "data", 4u, EMBED_FALSE);
    recv_app(0, frame,
             QuicFrame.build_connection_close(quic_frame_work, frame, EMBED_SIZEOF(frame), EMBED_FALSE, 0u, 0u,
                                              EMBED_NULL, 0u));
    TEST_ASSERT_TRUE(g_qc.draining);
    TEST_ASSERT_EQUAL_UINT(0u, send_app());
}

// The error of the CONNECTION_CLOSE frame in the last packet of send_app, or -1.
static int closes_with(embed_u64 want_type)
{
    QuicFrameHeader f;
    return sent_frame(want_type, &f) ? (int)f.close.error_code : -1;
}

// Sec 10.2.1: "An endpoint in the closing state sends a packet containing a CONNECTION_CLOSE frame in response to any
// incoming packet that it attributes to the connection." It "SHOULD limit the rate". Here the packets 1, 2, 4 and 8 get
// it.
void test_s10_2_1_the_close_answers_a_late_packet()
{
    open_app();
    quic_conn_close_transport(&g_qc, QUIC_ERR_INTERNAL);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_INT(QUIC_ERR_INTERNAL, closes_with(QUIC_FT_CONNECTION_CLOSE));
    TEST_ASSERT_EQUAL_UINT(0u, send_app());
    static const embed_bool ANSWER[9] = {EMBED_FALSE, EMBED_TRUE,  EMBED_TRUE,  EMBED_FALSE, EMBED_TRUE,
                                         EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE};
    for (embed_u64 pn = 1u; pn < 9u; pn++)
    {
        recv_app(pn, PING_ALONE, 1u);
        TEST_ASSERT_EQUAL(ANSWER[pn], send_app() > 0u);
        TEST_ASSERT_EQUAL_INT(ANSWER[pn] ? QUIC_ERR_INTERNAL : -1, closes_with(QUIC_FT_CONNECTION_CLOSE));
    }
    // Sec 10.2.2: after the close of the client, nothing goes out.
    embed_u8 frame[16];
    recv_app(9u, frame,
             QuicFrame.build_connection_close(quic_frame_work, frame, EMBED_SIZEOF(frame), EMBED_FALSE, 0u, 0u,
                                              EMBED_NULL, 0u));
    TEST_ASSERT_TRUE(g_qc.draining);
    TEST_ASSERT_EQUAL_UINT(0u, send_app());
    recv_app(10u, PING_ALONE, 1u);
    TEST_ASSERT_FALSE(QuicConnV.ok);
}

// Sec 10.2.3: before the end of the handshake, the close is in an Initial packet, a Handshake packet and a 1-RTT
// packet. A close of the application has its code in the last one alone.
void test_s10_2_3_the_close_at_each_level()
{
    for (embed_word app = 0u; app < 2u; app++)
    {
        fill();
        QuicInitialSecrets init;
        embed_u8 ch[1024];
        embed_word ch_len = 0u;
        feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
        if (app != 0u)
        {
            quic_conn_close_application(&g_qc, 0x77u);
        }
        else
        {
            quic_conn_close_transport(&g_qc, QUIC_ERR_INTERNAL);
        }
        static embed_u8 out[PROTOCORE_QUIC_MAX_DATAGRAM];
        static embed_u8 plain[PROTOCORE_QUIC_MAX_DATAGRAM];
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.send_args.out = out;
        QuicConnV.send_args.cap = EMBED_SIZEOF(out);
        QuicConn.send(g_qc_ctx);
        const embed_word n = QuicConnV.n;
        embed_word off = 0u;
        QuicPacketKeys *const keys[2] = {&init.server, &g_qc.tls.hs_server};
        static const embed_u8 TYPE[2] = {QUIC_LP_INITIAL, QUIC_LP_HANDSHAKE};
        QuicFrameHeader f;
        for (embed_word i = 0u; i < 2u; i++)
        {
            embed_word wire = 0u;
            embed_u8 type = 0u;
            const embed_word len = open_long(out + off, n - off, keys[i], plain, &wire, &type);
            TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, len);
            TEST_ASSERT_EQUAL_UINT8(TYPE[i], type);
            TEST_ASSERT_TRUE(QuicFrame.parse(quic_frame_work, plain, len, &f) > 0u);
            TEST_ASSERT_EQUAL_HEX64(QUIC_FT_CONNECTION_CLOSE, f.type);
            TEST_ASSERT_EQUAL_HEX64(app != 0u ? QUIC_ERR_APPLICATION : QUIC_ERR_INTERNAL, f.close.error_code);
            off += wire;
        }
        TEST_ASSERT_TRUE(off < n);
        const embed_word len = open_short(out + off, n - off, EMBED_SIZEOF(CLIENT_SCID), &g_qc.tls.ap_server, plain);
        TEST_ASSERT_NOT_EQUAL(PROTOCORE_WORD_MAX, len);
        TEST_ASSERT_TRUE(QuicFrame.parse(quic_frame_work, plain, len, &f) > 0u);
        TEST_ASSERT_EQUAL_HEX64(app != 0u ? QUIC_FT_CONNECTION_CLOSE_APP : QUIC_FT_CONNECTION_CLOSE, f.type);
        TEST_ASSERT_EQUAL_HEX64(app != 0u ? 0x77u : QUIC_ERR_INTERNAL, f.close.error_code);
    }
}

// Sec 10.1: the idle time is "the minimum of the max_idle_timeout value advertised by both endpoints", and it has three
// Probe Timeouts at least. A packet that does not open does not start it again.
void test_s10_1_the_idle_time_of_both_ends()
{
    typedef struct
    {
        embed_u64 ours;
        embed_u64 theirs;
        embed_u32 limit; // 0: none
    } Case;
    static const Case EACH[6] = {{30000u, 0u, 30000u}, {30000u, 9000u, 9000u}, {8000u, 9000u, 8000u},
                                 {0u, 9000u, 9000u},   {30000u, 10u, 78u},     {0u, 0u, 0u}};
    for (embed_word i = 0u; i < 6u; i++)
    {
        open_app();
        while (send_app() > 0u)
        {
        }
        recv_ack(0u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u);
        g_qc.tls.cfg.params.max_idle_timeout = EACH[i].ours;
        g_qc.tls.peer.max_idle_timeout = EACH[i].theirs;
        time_is(5000u);
        TEST_ASSERT_FALSE(QuicConnV.idle);
        static const embed_u8 NOISE[64] = {0x40, 0x51, 0x52, 0x53, 0x54, 1, 2, 3};
        QuicConnV.recv_args.datagram = NOISE;
        QuicConnV.recv_args.len = EMBED_SIZEOF(NOISE);
        QuicConn.recv(g_qc_ctx);
        if (EACH[i].limit == 0u)
        {
            time_is(4000000000u);
            TEST_ASSERT_FALSE(QuicConnV.idle);
            continue;
        }
        time_is(5000u + EACH[i].limit - 1u);
        TEST_ASSERT_FALSE(QuicConnV.idle);
        time_is(5000u + EACH[i].limit);
        TEST_ASSERT_TRUE(QuicConnV.idle);
    }
}

// Sec 10.1: "An endpoint also restarts its idle timer when sending an ack-eliciting packet if no other ack-eliciting
// packets have been sent since last receiving and processing a packet."
void test_s10_1_the_first_packet_starts_the_idle_time_again()
{
    open_app();
    while (send_app() > 0u)
    {
    }
    recv_ack(0u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u);
    g_qc.tls.cfg.params.max_idle_timeout = 10000u;
    time_is(0u);
    time_is(100u);
    (void)queue_stream(0, "x", 1u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT32(100u, g_qc.idle_ms);
    time_is(200u);
    (void)queue_stream(0, "y", 1u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_EQUAL_UINT32(100u, g_qc.idle_ms);
}

// Sec 12.2: "Receivers SHOULD ignore any subsequent packets with a different Destination Connection ID than the first
// packet in the datagram." Sec 7.2: an Initial packet with another Source Connection ID goes away.
void test_s12_2_one_connection_id_in_a_datagram()
{
    static const embed_u8 OTHER[4] = {0xE1, 0xE2, 0xE3, 0xE4};
    static const embed_u8 PINGS[4] = {QUIC_FT_PING};
    static embed_u8 dg[1500];
    for (embed_word i = 0u; i < 3u; i++)
    {
        fill();
        QuicInitialSecrets init;
        embed_u8 ch[1024];
        embed_word ch_len = 0u;
        feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
        embed_word len = 0u;
        if (i < 2u)
        {
            g_small_initial = EMBED_TRUE;
            len = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                             EMBED_SIZEOF(CLIENT_SCID), 1u, &init.client, PINGS, EMBED_SIZEOF(PINGS));
            g_small_initial = EMBED_FALSE;
        }
        // The second packet: the same ID, the ID of the server, or a first packet from another source.
        len += build_long(dg + len, EMBED_SIZEOF(dg) - len, QUIC_LP_INITIAL, i == 1u ? SERVER_SCID : ODCID,
                          i == 1u ? EMBED_SIZEOF(SERVER_SCID) : EMBED_SIZEOF(ODCID), i == 2u ? OTHER : CLIENT_SCID,
                          EMBED_SIZEOF(CLIENT_SCID), 2u, &init.client, PINGS, EMBED_SIZEOF(PINGS));
        QuicConnV.bind.b = g_qc_b;
        QuicConnV.recv_args.datagram = dg;
        QuicConnV.recv_args.len = len;
        QuicConn.recv(g_qc_ctx);
        static const embed_u64 LARGEST[3] = {2u, 1u, 0u};
        TEST_ASSERT_EQUAL_UINT64(LARGEST[i], g_qc.space[QUIC_ENC_INITIAL].rx.largest);
    }
}

// Sec 18.2: no datagram is larger than the max_udp_payload_size of the client.
void test_s18_2_the_datagram_size_of_the_client()
{
    static char big[1400];
    open_app();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big, .val = 'a', .bytes = EMBED_SIZEOF(big));
    g_qc.tls.peer.max_udp_payload_size = 1200u;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(big), queue_stream(0, big, EMBED_SIZEOF(big), EMBED_FALSE));
    TEST_ASSERT_TRUE(send_app() <= 1200u);
    TEST_ASSERT_TRUE(send_app() > 0u);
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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];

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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];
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

    g_qc.path[0].proven = EMBED_TRUE;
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
    embed_u8 dg[1500];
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (frames + fl), .val = (embed_u8)(0), .bytes = (1170 - fl));
    fl = 1170;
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

    g_qc.path[0].proven = EMBED_TRUE;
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

    g_qc.path[0].proven = EMBED_TRUE;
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
    QuicInitialSecrets init;
    embed_u8 ch[512];
    embed_word ch_len = 0;
    feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
    TEST_ASSERT_TRUE(send_any() > 0u);
    g_qc.path[0].proven = EMBED_TRUE;

    // RFC 9002 sec 6.2.2: "This results in handshakes starting with a PTO of 1 second". Sec 6.2.1: each one is two
    // times the one before it. The engine stops at 256 times.
    embed_u32 now = 0u;
    for (embed_u32 i = 0u; i < 10u; i++)
    {
        const embed_u32 period = 999u << (i < 8u ? i : 8u);
        time_is(now + period - 1u);
        TEST_ASSERT_EQUAL_UINT(0u, send_any());
        now += period;
        time_is(now);
        TEST_ASSERT_TRUE(send_any() > 0u);
        while (send_any() > 0u)
        {
        }
    }
    TEST_ASSERT_EQUAL_UINT8(8, g_qc.pto_count);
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
    embed_u8 dg[1500];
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
    static const int LEVELS[3] = {QUIC_ENC_INITIAL, QUIC_ENC_HANDSHAKE, QUIC_ENC_APP};
    static const QuicPnSent PACKET = {.pn = 3u, .has = {.control = CTL_CRYPTO}, .size = 100u};
    for (embed_word i = 0u; i < 6u; i++)
    {
        const int level = LEVELS[i % 3u];
        const embed_bool gone = (embed_bool)(i >= 3u);
        init_conn(&g_qc, EMBED_NULL);
        g_qc.path[0].proven = EMBED_TRUE;
        pn_sent(&g_qc.space[level].tx, &PACKET);
        g_qc.space[level].discarded = gone;
        time_is(LONG_MS);
        // Sec 6.2.1: "An endpoint MUST NOT set its PTO timer for the Application Data packet number space until the
        // handshake is confirmed."
        TEST_ASSERT_EQUAL(!gone && level != QUIC_ENC_APP, g_qc.space[level].probe);
        TEST_ASSERT_EQUAL_UINT8(!gone && level != QUIC_ENC_APP ? 1u : 0u, g_qc.pto_count);
    }
    // Sec 6.2.2.1: "If no additional data can be sent, the server's PTO timer MUST NOT be armed until datagrams have
    // been received from the client".
    init_conn(&g_qc, EMBED_NULL);
    pn_sent(&g_qc.space[QUIC_ENC_INITIAL].tx, &PACKET);
    time_is(LONG_MS);
    TEST_ASSERT_FALSE(g_qc.space[QUIC_ENC_INITIAL].probe);
    g_qc.path[0].came = 1u;
    time_is(LONG_MS);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_INITIAL].probe);
}

void test_quic_conn_pto_disarms_when_all_acked()
{
    open_app();
    while (send_app() > 0u)
    {
    }
    g_qc.pto_count = 3u;
    recv_ack(0u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.pto_count); // sec 6.2.1: an ACK takes the backoff away
    time_is(10u * LONG_MS);
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.pto_count);
    TEST_ASSERT_EQUAL_UINT(0u, send_app());
}

void test_quic_conn_pto_requeues_handshake_done_once()
{
    QuicFrameHeader f;
    open_app();
    while (send_app() > 0u)
    {
    }
    for (embed_u32 turn = 1u; turn < 4u; turn++)
    {
        time_is(turn * LONG_MS);
        TEST_ASSERT_EQUAL_HEX32(CTL_HANDSHAKE_DONE, g_qc.control_due & CTL_HANDSHAKE_DONE);
        TEST_ASSERT_TRUE(send_app() > 0u);
        TEST_ASSERT_TRUE(sent_frame(QUIC_FT_HANDSHAKE_DONE, &f));
        TEST_ASSERT_EQUAL_UINT(0u, send_app());
    }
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
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_second.ctx, .val = 0, .bytes = EMBED_SIZEOF(g_second.ctx));
    QuicConnV.stream_send_args.stream_id = 0;
    QuicConnV.stream_send_args.data = (const embed_u8 *)"x";
    QuicConnV.stream_send_args.len = 1;
    QuicConn.stream_send(g_second.ctx);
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
    embed_u8 dg[1500];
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
    embed_u8 dg[1500];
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

// Sec 10.2.3: after the end of the handshake, a close goes out in a 1-RTT packet.
void test_quic_conn_close_at_a_level_that_ended()
{
    open_app();
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_INITIAL].discarded);
    queue_close(&g_qc, QUIC_ERR_PROTOCOL_VIOLATION, 0, EMBED_FALSE);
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

// Give the engine a CRYPTO frame in an Initial packet.
static void recv_initial_crypto(QuicInitialSecrets *init, embed_u64 pn, embed_u64 offset, const embed_u8 *data,
                                embed_word len)
{
    static embed_u8 frame[1100];
    static embed_u8 dg[1500];
    const embed_word fl = QuicFrame.build_crypto(quic_frame_work, frame, EMBED_SIZEOF(frame), offset, data, len);
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), CLIENT_SCID,
                                         EMBED_SIZEOF(CLIENT_SCID), pn, &init->client, frame, fl);
    QuicConn.recv(g_qc_ctx);
}

// RFC 9001 sec 4.1.3: a packet from an earlier level "MUST NOT contain data that extends past the end of previously
// received data in that flow". A copy of the data that came has no effect.
void test_rfc9001_s4_1_3_no_data_after_the_client_hello()
{
    static const embed_u8 MORE[1] = {0u};
    fill();
    QuicInitialSecrets init;
    embed_u8 ch[1024];
    embed_word ch_len = 0u;
    feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
    recv_initial_crypto(&init, 1u, 0u, ch, ch_len);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    recv_initial_crypto(&init, 2u, ch_len, MORE, 1u);
    assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
}

// The same sec: data of the level before "that TLS has not consumed" is a PROTOCOL_VIOLATION when the next keys come.
// RFC 9001 sec 8.4: so is a ClientHello with a legacy_session_id.
void test_rfc9001_s4_1_3_data_behind_the_client_hello()
{
    embed_u8 ch[1024];
    embed_u8 part[1024];
    for (embed_word session = 0u; session < 2u; session++)
    {
        fill();
        QuicInitialSecrets init;
        embed_word ch_len = 0u;
        feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
        QuicConnV.init_args.peer = &HOME;
        QuicTlsConfig cfg;
        make_cfg(&cfg);
        QuicConnV.init_args.cfg = &cfg;
        QuicConn.init(g_qc_ctx); // a new connection that got no packet
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = part, .src = ch, .bytes = ch_len);
        embed_word len = ch_len;
        if (session != 0u)
        {
            // The session ID comes behind the header (4), the version (2) and the random (32). It has one octet here.
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = part + 40, .src = ch + 39, .bytes = ch_len - 39u);
            part[38] = 1u;
            part[39] = 0x55u;
            part[2] = (embed_u8)((ch_len - 3u) >> 8); // explicit cast: the message has less than 65536 octets
            part[3] = (embed_u8)(ch_len - 3u);        // explicit cast: the low octet
        }
        else
        {
            part[ch_len] = TLS_HS_FINISHED;
        }
        len++;
        recv_initial_crypto(&init, 0u, 0u, part, len);
        assert_refused(QUIC_ERR_PROTOCOL_VIOLATION);
    }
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

// Put a packet of 100 octets into the table.
static void sends(embed_u64 pn, QuicPnContent has, embed_u32 at_ms)
{
    const QuicPnSent packet = {.pn = pn, .has = has, .at_ms = at_ms, .size = 100u};
    pn_sent(&g_tx, &packet);
}

// Take the ACK frame, and then the lost packets at the time @p now_ms, where the wait is 100 ms.
static QuicPnTaken g_acked, g_lost;

static embed_u32 takes(const QuicAckFrame *ack, embed_u32 now_ms)
{
    g_acked = (QuicPnTaken){.count = 0u};
    g_lost = (QuicPnTaken){.count = 0u};
    pn_acked(&g_tx, ack, &g_acked);
    return pn_lost(&g_tx, ack->largest, now_ms, 100u, &g_lost);
}

void test_pn_table_has_room_until_it_is_full()
{
    space_begin();
    for (embed_u64 pn = 0u; pn < PROTOCORE_QUIC_INFLIGHT; pn++)
    {
        TEST_ASSERT_TRUE(pn_room(&g_tx));
        sends(pn, stream(0u), 0u);
    }
    TEST_ASSERT_FALSE(pn_room(&g_tx));
    sends(99u, stream(7u), 0u); // a full table does not change
    TEST_ASSERT_EQUAL_HEX32(1u, pn_waiting(&g_tx).streams);
}

void test_pn_ack_removes_only_what_it_has()
{
    space_begin();
    sends(0u, stream(0u), 0u);
    sends(1u, stream(1u), 0u);
    sends(2u, (QuicPnContent){.control = 4u}, 0u);
    TEST_ASSERT_EQUAL_UINT32(300u, pn_octets(&g_tx));
    const QuicAckFrame ack = {.largest = 1u};
    TEST_ASSERT_EQUAL_UINT32(100u, takes(&ack, 0u)); // the packet 0 counts as lost in 100 ms
    TEST_ASSERT_EQUAL_UINT(1u, g_acked.count);
    TEST_ASSERT_EQUAL_UINT64(1u, g_acked.out[0].pn);
    TEST_ASSERT_EQUAL_UINT(0u, g_lost.count);
    TEST_ASSERT_EQUAL_HEX32(1u, pn_waiting(&g_tx).streams);
    TEST_ASSERT_EQUAL_HEX32(4u, pn_waiting(&g_tx).control);
    TEST_ASSERT_EQUAL_UINT32(200u, pn_octets(&g_tx));

    // The same ACK again removes nothing.
    (void)takes(&ack, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, g_acked.count);
}

// RFC 9002 sec 6.1.2: the timer runs for the packet that is the first to be too old, at any place in the table.
void test_pn_the_timer_is_for_the_oldest_packet()
{
    static const embed_u32 AT_MS[2][2] = {{0u, 50u}, {50u, 0u}};
    for (embed_word i = 0u; i < 2u; i++)
    {
        space_begin();
        sends(0u, stream(0u), AT_MS[i][0]);
        sends(1u, stream(1u), AT_MS[i][1]);
        sends(2u, stream(2u), 55u);
        const QuicAckFrame ack = {.largest = 2u};
        TEST_ASSERT_EQUAL_UINT32(40u, takes(&ack, 60u));
    }
}

// Sec 19.3.1: the next range ends at smallest - gap - 2.
void test_pn_ack_ranges()
{
    space_begin();
    for (embed_u64 pn = 0u; pn < 9u; pn++)
    {
        sends(pn, stream((embed_u32)pn), 0u); // Explicit cast: nine bits of the mask
    }
    // 8 and 7, then 4, then 2 and 1. The packets 6, 5, 3 and 0 are not in a range.
    static const embed_u8 RANGES[4] = {1u, 0u, 0u, 1u};
    const QuicAckFrame ack = {
        .largest = 8u, .range_count = 2u, .first_range = 1u, .ranges = RANGES, .ranges_len = EMBED_SIZEOF(RANGES)};
    (void)takes(&ack, 0u);
    TEST_ASSERT_EQUAL_UINT(5u, g_acked.count);
    TEST_ASSERT_EQUAL_HEX32((1u << 5) | (1u << 3) | (1u << 0), g_lost.has.streams); // three or more before 8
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
        sends(pn, stream(0u), 0u);
        embed_bool came = EMBED_FALSE;
        for (embed_word i = 0u; i < 6u; i++)
        {
            came = (embed_bool)(came || CAME[i] == pn);
        }
        (void)takes(&f.ack, 0u);
        TEST_ASSERT_EQUAL(came, g_acked.count != 0u);
    }
}

void test_pn_loss_needs_three_later_packets()
{
    space_begin();
    sends(0u, stream(0u), 0u);
    QuicAckFrame ack = {.largest = 2u};
    (void)takes(&ack, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, g_lost.count);
    ack.largest = 3u;
    TEST_ASSERT_EQUAL_UINT32(0u, takes(&ack, 0u));
    TEST_ASSERT_EQUAL_HEX32(1u, g_lost.has.streams);
    TEST_ASSERT_EQUAL_HEX32(0u, pn_waiting(&g_tx).streams);
}

// RFC 9002 sec 6.1.2: "Once a later packet within the same packet number space has been acknowledged, an endpoint
// SHOULD declare an earlier packet lost if it was sent a threshold amount of time in the past."
void test_pn_loss_by_time()
{
    space_begin();
    sends(0u, stream(0u), 10u);
    sends(1u, stream(1u), 40u);
    sends(3u, stream(3u), 0u); // later than the packet with the ACK
    const QuicAckFrame ack = {.largest = 2u};
    TEST_ASSERT_EQUAL_UINT32(1u, takes(&ack, 109u));
    TEST_ASSERT_EQUAL_UINT(0u, g_lost.count);
    TEST_ASSERT_EQUAL_UINT32(30u, takes(&ack, 110u));
    TEST_ASSERT_EQUAL_HEX32(1u, g_lost.has.streams);
    TEST_ASSERT_EQUAL_UINT32(0u, takes(&ack, 140u));
    TEST_ASSERT_EQUAL_HEX32(2u, g_lost.has.streams);
    TEST_ASSERT_EQUAL_HEX32(8u, pn_waiting(&g_tx).streams);
}

void test_pn_forget_keeps_the_packets_in_flight()
{
    space_begin();
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_QUIC_INFLIGHT, pn_oldest(&g_tx));
    sends(6u, (QuicPnContent){.streams = 3u, .control = 1u}, 0u);
    sends(5u, stream(0u), 0u);
    TEST_ASSERT_EQUAL_UINT(1u, pn_oldest(&g_tx));
    pn_forget(&g_tx, stream(0u));
    TEST_ASSERT_EQUAL_HEX32(2u, pn_waiting(&g_tx).streams);
    TEST_ASSERT_EQUAL_HEX32(1u | CTL_BARE, pn_waiting(&g_tx).control);
    TEST_ASSERT_EQUAL_UINT32(200u, pn_octets(&g_tx));
}

// ---------------------------------------------------------------------------
// The path: RFC 9002 sec 5 (its round trip time), sec 6.2 (the Probe Timeout) and sec 7 (its window)
// ---------------------------------------------------------------------------

static void route_is(embed_u32 rtt_8, embed_u32 var_4, embed_u32 least)
{
    TEST_ASSERT_EQUAL_UINT32(rtt_8, g_qc.route.rtt_8);
    TEST_ASSERT_EQUAL_UINT32(var_4, g_qc.route.var_4);
    TEST_ASSERT_EQUAL_UINT32(least, g_qc.route.rtt_least);
}

// Sec 5.3: the first measure sets the two values. The next ones move them by 1/8 and 1/4, without the delay of the
// client.
void test_rfc9002_s5_3_the_round_trip_time()
{
    open_app();
    route_begin(&g_qc);
    TEST_ASSERT_EQUAL_UINT32(333u, g_qc.route.rtt_8 >> 3);
    route_measure(&g_qc, 100u, 90u);
    route_is(800u, 200u, 100u);
    route_measure(&g_qc, 140u, 20u); // 120 without the delay
    route_is(820u, 168u, 100u);
    route_measure(&g_qc, 200u,
                  60u); // sec 5.3: "MUST use the lesser of the acknowledgment delay and the peer's max_ack_delay"
    route_is(820u - 102u + 175u, 168u - 42u + 64u, 100u);
    const embed_u32 rtt_8 = g_qc.route.rtt_8;
    route_measure(&g_qc, 110u, 20u); // sec 5.3: no delay goes off where the value would be below min_rtt
    TEST_ASSERT_EQUAL_UINT32(rtt_8 - (rtt_8 >> 3) + 110u, g_qc.route.rtt_8);
    route_measure(&g_qc, 50u, 0u);
    TEST_ASSERT_EQUAL_UINT32(50u, g_qc.route.rtt_least);
    route_measure(&g_qc, 0xFFFFFFFFu, 0u);
    TEST_ASSERT_EQUAL_UINT32(QUIC_RTT_MOST_MS, g_qc.route.rtt_last);
}

// Sec 5.1: the measure is the time "since the largest acknowledged packet was sent". Sec 6.2.1: PTO = smoothed_rtt +
// max(4*rttvar, kGranularity) + max_ack_delay.
void test_rfc9002_s5_1_an_ack_measures_the_path()
{
    open_app();
    route_begin(&g_qc);
    time_is(1000u);
    (void)queue_stream(0, "a", 1u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    QuicConnV.timeout_args.now_ms = 1040u;
    recv_ack(0u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0u);
    route_is(320u, 80u, 40u);
    TEST_ASSERT_EQUAL_UINT32(40u + 80u + 25u, pto_base(&g_qc));

    // An ACK of a number that had its ACK before gives no measure.
    QuicConnV.timeout_args.now_ms = 1900u;
    recv_ack(1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0u);
    route_is(320u, 80u, 40u);

    // The last packet has only an ACK. Its time counts, because the frame has a new packet that needed an ACK.
    time_is(2000u);
    (void)queue_stream(0, "b", 1u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    recv_app(2u, PING_ALONE, 1u);
    QuicConnV.timeout_args.now_ms = 2010u;
    TEST_ASSERT_TRUE(send_app() > 0u);
    QuicConnV.timeout_args.now_ms = 2050u;
    recv_ack(3u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 1u);
    TEST_ASSERT_EQUAL_UINT32(40u, g_qc.route.rtt_last);
}

// Sec 5.3 and RFC 9000 sec 19.3: the delay in the frame has units of 8 microseconds here. A client can give any value,
// and a value with no sense does not break the sum. RFC 9000 sec 9.4: a packet from the path before gives no measure.
void test_rfc9002_s5_3_the_delay_of_an_ack()
{
    embed_u8 frame[32];
    open_app();
    while (send_app() > 0u)
    {
    }
    static const embed_u64 DELAY[2] = {1250u, 0x3FFFFFFFFFFFFFFFull}; // 10 ms, and the largest one
    static const embed_u32 AFTER[2] = {8u * 100u - 100u + 110u, 8u * 100u - 100u + 95u};
    for (embed_word i = 0u; i < 2u; i++)
    {
        route_begin(&g_qc);
        route_measure(&g_qc, 100u, 0u);
        g_qc.route.rtt_least = 50u;
        const embed_u32 now = 1000u * (embed_u32)(i + 1u); // explicit cast: a small number
        time_is(now);
        (void)queue_stream(0, "a", 1u, EMBED_FALSE);
        TEST_ASSERT_TRUE(send_app() > 0u);
        QuicConnV.timeout_args.now_ms = now + 120u;
        const embed_u64 last = g_qc.space[QUIC_ENC_APP].next_pn - 1u;
        recv_app(i, frame, QuicFrame.build_ack(quic_frame_work, frame, EMBED_SIZEOF(frame), last, DELAY[i], 0u));
        TEST_ASSERT_EQUAL_UINT32(AFTER[i], g_qc.route.rtt_8);
    }
    time_is(5000u);
    (void)queue_stream(0, "b", 1u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    g_qc.now_ms = 5010u;
    route_begin(&g_qc);
    QuicConnV.timeout_args.now_ms = 5050u;
    recv_ack(5u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0u);
    TEST_ASSERT_FALSE(g_qc.route.known);
}

// Sec 6.2: "A PTO timer expiration event does not indicate packet loss and MUST NOT cause prior unacknowledged packets
// to be marked as lost." The probe has the content of the packet, and the window stays.
void test_rfc9002_s6_2_a_probe_marks_no_packet_as_lost()
{
    QuicFrameHeader f;
    open_app();
    recv_first_ack(0u);
    (void)queue_stream(0, "abc", 3u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    const embed_u32 window = g_qc.route.window;
    const embed_u32 out = in_flight(&g_qc);
    time_is(LONG_MS);
    TEST_ASSERT_EQUAL_UINT32(out, in_flight(&g_qc));
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT8_ARRAY("abc", f.stream.data, 3);
    TEST_ASSERT_TRUE(in_flight(&g_qc) > out);
    TEST_ASSERT_EQUAL_UINT32(window, g_qc.route.window);
    TEST_ASSERT_EQUAL_UINT(0u, send_app());
}

// Sec 6.2.4: "When there is no data to send, the sender SHOULD send a PING". Sec 7.5: "Probe packets MUST NOT be
// blocked by the congestion controller."
void test_rfc9002_s6_2_4_a_probe_with_nothing_to_send()
{
    QuicFrameHeader f;
    open_app();
    while (send_app() > 0u)
    {
    }
    g_qc.space[QUIC_ENC_APP].tx = (QuicPnTx){.sent = {{.pn = 0u}}};
    g_qc.space[QUIC_ENC_APP].tx.sent[0] = (QuicPnSent){.pn = 0u, .has = {.control = CTL_BARE}, .size = 90000u};
    time_is(LONG_MS);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_PING, &f));
    TEST_ASSERT_EQUAL_UINT(0u, send_app());

    // A full table gives the entry of its oldest packet to the probe, and the content of that packet goes out again.
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        g_qc.space[QUIC_ENC_APP].tx.sent[i] =
            (QuicPnSent){.pn = i, .has = {.control = i == 0u ? CTL_MAX_DATA : CTL_BARE}, .size = 50u};
    }
    time_is(3u * LONG_MS);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_MAX_DATA, &f));
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        TEST_ASSERT_NOT_EQUAL(0u, g_qc.space[QUIC_ENC_APP].tx.sent[i].pn);
    }
}

// Sec 6.1.2: a packet can count as lost by its age, with a timer. The Probe Timeout waits for that timer (sec 6.2.1).
void test_rfc9002_s6_1_2_the_timer_of_a_loss()
{
    QuicFrameHeader f;
    open_app();
    while (send_app() > 0u)
    {
    }
    recv_ack(0u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u);
    route_begin(&g_qc);
    route_measure(&g_qc, 80u, 0u);
    time_is(1000u);
    (void)queue_stream(0, "a", 1u, EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    recv_app(1u, PING_ALONE, 1u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    QuicConnV.timeout_args.now_ms = 1080u;
    recv_ack(2u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0u); // the ACK of the later packet
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_APP].loss_armed);
    time_is(1089u);
    TEST_ASSERT_EQUAL_UINT(0u, send_app());
    time_is(1090u); // 9/8 of 80 ms
    TEST_ASSERT_EQUAL_UINT8(0u, g_qc.pto_count);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
    TEST_ASSERT_FALSE(g_qc.space[QUIC_ENC_APP].loss_armed);
}

// Sec 7.2: the window starts at ten datagrams, and at 14720 octets at most. Sec 7.3.1: "the congestion window increases
// by the number of bytes acknowledged". Sec 7.3.2: a loss halves it one time in a recovery period.
void test_rfc9002_s7_3_the_window()
{
    open_app();
    QuicRoute *const route = &g_qc.route;
    g_qc.now_ms = 100u;
    route_begin(&g_qc);
    TEST_ASSERT_EQUAL_UINT32(10u * PROTOCORE_QUIC_MAX_DATAGRAM, route->window);
    route->window = 4000u;
    QuicPnSent packet = {.pn = 1u, .at_ms = 150u, .size = 1000u};
    window_grow(route, &packet, EMBED_FALSE); // sec 7.8: "When bytes in flight is smaller than the congestion window"
    TEST_ASSERT_EQUAL_UINT32(4000u, route->window);
    window_grow(route, &packet, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(5000u, route->window);
    packet.at_ms = 99u; // a packet of the path before
    window_grow(route, &packet, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(5000u, route->window);

    QuicPnTaken lost = {.out = {{.pn = 2u, .at_ms = 160u}}, .count = 1u};
    g_qc.now_ms = 200u;
    route->window = 8000u;
    window_shrink(&g_qc, &lost, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(4000u, route->window);
    TEST_ASSERT_EQUAL_UINT32(4000u, route->threshold);
    lost.out[0].at_ms = 190u; // it went out before the recovery period
    window_shrink(&g_qc, &lost, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(4000u, route->window);
    packet.at_ms = 200u;
    window_grow(route, &packet, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(4000u, route->window);

    // Sec 7.3.3: "at most one maximum datagram size for each congestion window that is acknowledged"
    packet.at_ms = 201u;
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        window_grow(route, &packet, EMBED_TRUE);
        TEST_ASSERT_EQUAL_UINT32(4000u, route->window);
    }
    window_grow(route, &packet, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(4000u + PROTOCORE_QUIC_MAX_DATAGRAM, route->window);

    // Sec 7.2: the window has two datagrams at least. The table of the packets gives the largest one.
    lost.out[0].at_ms = 300u;
    g_qc.now_ms = 310u;
    route->window = 3000u;
    window_shrink(&g_qc, &lost, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(2u * PROTOCORE_QUIC_MAX_DATAGRAM, route->window);
    route->window = QUIC_WINDOW_MOST;
    route->threshold = 0xFFFFFFFFu;
    packet.at_ms = 400u;
    window_grow(route, &packet, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(QUIC_WINDOW_MOST, route->window);
    lost.out[0].at_ms = 50u; // a loss of the path before
    g_qc.now_ms = 500u;
    route->recovers = EMBED_FALSE;
    window_shrink(&g_qc, &lost, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(QUIC_WINDOW_MOST, route->window);
}

// Sec 7: "An endpoint MUST NOT send a packet if it would cause bytes_in_flight to be larger than the congestion
// window". An ACK alone does not count.
void test_rfc9002_s7_new_data_waits_for_the_window()
{
    static char big[1300];
    QuicFrameHeader f;
    open_app();
    while (send_app() > 0u)
    {
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = big, .val = 'a', .bytes = EMBED_SIZEOF(big));
    g_qc.route.window = 2u * PROTOCORE_QUIC_MAX_DATAGRAM;
    (void)queue_stream(0, big, EMBED_SIZEOF(big), EMBED_FALSE);
    TEST_ASSERT_TRUE(send_app() > 1300u);
    (void)queue_stream(0, "b", 1u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(0u, send_app());
    TEST_ASSERT_TRUE(in_flight(&g_qc) <= g_qc.route.window);
    recv_app(0u, PING_ALONE, 1u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_ACK, &f));
    TEST_ASSERT_FALSE(sent_frame(QUIC_FT_STREAM, &f));
    recv_ack(1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u);
    TEST_ASSERT_TRUE(send_app() > 0u);
    TEST_ASSERT_TRUE(sent_frame(QUIC_FT_STREAM, &f));
    TEST_ASSERT_EQUAL_UINT64(1300u, f.stream.offset);
}

// The example of sec 7.6.3: the timeout is 2, and the client got none of the packets from 1 to 8. The time between them
// is 7, and that is more than 3 times 2.
void test_rfc9002_s7_6_persistent_congestion()
{
    open_app();
    g_qc.tls.peer.max_ack_delay = 0u;
    route_begin(&g_qc);
    g_qc.route.known = EMBED_TRUE;
    g_qc.route.known_ms = 0u;
    g_qc.route.rtt_8 = 8000u;
    g_qc.route.var_4 = 1000u;
    g_qc.now_ms = 12200u;
    TEST_ASSERT_EQUAL_UINT32(2000u, pto_base(&g_qc));
    QuicPnTaken lost = {.out = {{.at_ms = 1000u}, {.at_ms = 5000u}, {.at_ms = 8000u}}, .count = 3u};
    QuicPnTaken acked = {.out = {{.at_ms = 12000u}}, .count = 1u};
    TEST_ASSERT_TRUE(route_is_dead(&g_qc, &lost, &acked, EMBED_TRUE, 0u));
    // Sec 7.6.2: "none of the packets sent between the send times of these two packets are acknowledged"
    acked.out[0].at_ms = 2000u;
    TEST_ASSERT_FALSE(route_is_dead(&g_qc, &lost, &acked, EMBED_TRUE, 0u));
    acked.out[0].at_ms = 12000u;
    TEST_ASSERT_FALSE(route_is_dead(&g_qc, &lost, &acked, EMBED_TRUE, 2000u));
    lost.out[2].at_ms = 7000u; // 6 is not more than 6
    TEST_ASSERT_FALSE(route_is_dead(&g_qc, &lost, &acked, EMBED_FALSE, 0u));
    lost.out[2].at_ms = 8000u;
    g_qc.route.known_ms = 1001u; // "a prior RTT sample existed when these two packets were sent"
    TEST_ASSERT_FALSE(route_is_dead(&g_qc, &lost, &acked, EMBED_FALSE, 0u));
    g_qc.route.known_ms = 0u;
    g_qc.route.known = EMBED_FALSE; // no sample exists at all
    TEST_ASSERT_FALSE(route_is_dead(&g_qc, &lost, &acked, EMBED_FALSE, 0u));
    g_qc.route.known = EMBED_TRUE;
    lost.count = 0u;
    TEST_ASSERT_FALSE(route_is_dead(&g_qc, &lost, &acked, EMBED_FALSE, 0u));

    // "the sender's congestion window MUST be reduced to the minimum congestion window"
    lost.count = 1u;
    g_qc.route.rtt_least = 5u;
    g_qc.route.rtt_last = 700u;
    window_shrink(&g_qc, &lost, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(2u * PROTOCORE_QUIC_MAX_DATAGRAM, g_qc.route.window);
    TEST_ASSERT_EQUAL_UINT32(700u, g_qc.route.rtt_least);
}

// The octet at the offset @p at of the long answer.
static char octet_at(embed_u64 at)
{
    return (char)('a' + (at * 7u + (at >> 9)) % 26u); // explicit cast: a letter
}

// One datagram on its way to the client.
typedef struct
{
    embed_u32 due_ms;
    embed_u8 plain[PROTOCORE_QUIC_MAX_DATAGRAM];
    embed_word len;
    embed_u64 pn;
    embed_bool used;
} OnTheWay;

// A long answer goes over a path of 40 ms, which loses one packet in @p one_in in each direction. The client takes each
// octet in its place and acknowledges what came. The result is the time of the transfer, in milliseconds.
static embed_u32 long_answer(embed_u64 octets, embed_u32 one_in, embed_u32 seed)
{
    static OnTheWay way[64];
    static embed_u8 have[25600]; // one bit for each octet
    embed_u64 put = 0u;
    embed_u64 whole = 0u;
    embed_u64 client_pn = 1u;
    embed_bool fin = EMBED_FALSE;
    QuicPnRx came = {.largest = 0u};
    g_client_largest = 0u;
    QuicConnV.timeout_args.now_ms = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = way, .val = 0u, .bytes = EMBED_SIZEOF(way));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = have, .val = 0u, .bytes = EMBED_SIZEOF(have));
    open_app();
    recv_stream(0u, 0u, 0u, "GET", 3u, EMBED_TRUE);
    g_qc.tx_limit = octets;
    entry_of(0u)->tx_limit = octets;
    for (embed_u32 now = 0u; now < 600000u; now += 5u)
    {
        // What arrives now: each STREAM octet goes in its place, and a new packet is due for an ACK
        QuicFrameHeader f;
        embed_bool news = EMBED_FALSE;
        for (embed_word i = 0u; i < 64u; i++)
        {
            if (!way[i].used || way[i].due_ms > now)
            {
                continue;
            }
            way[i].used = EMBED_FALSE;
            pn_came(&came, way[i].pn);
            g_client_largest = came.largest;
            news = EMBED_TRUE;
            for (embed_word off = 0u; off < way[i].len;)
            {
                const embed_word n = QuicFrame.parse(quic_frame_work, way[i].plain + off, way[i].len - off, &f);
                TEST_ASSERT_TRUE(n > 0u);
                off += n;
                if (f.type < QUIC_FT_STREAM || f.type > QUIC_FT_STREAM + 7u)
                {
                    continue;
                }
                fin = (embed_bool)(fin || (f.type & 1u) != 0u);
                for (embed_u64 k = 0u; k < f.stream.length; k++)
                {
                    const embed_u64 at = f.stream.offset + k;
                    TEST_ASSERT_TRUE(at < octets);
                    TEST_ASSERT_EQUAL_UINT8(octet_at(at), f.stream.data[k]);
                    whole += (have[at >> 3] >> (at & 7u)) & 1u ? 0u : 1u;
                    have[at >> 3] |= (embed_u8)(1u << (at & 7u)); // explicit cast: one bit
                }
            }
        }
        // The end: each octet came, and the stream ended
        if (whole == octets && fin)
        {
            TEST_ASSERT_FALSE(g_qc.close_queued);
            return now;
        }
        time_is(now);
        seed = seed * 1103515245u + 12345u;
        // The client sends its ACK, and the path can lose it
        if (news && (one_in == 0u || (seed >> 16) % one_in != 0u))
        {
            embed_u8 frame[64];
            recv_app(client_pn, frame,
                     QuicFrame.build_ack_ranges(quic_frame_work, frame, EMBED_SIZEOF(frame), came.largest, came.seen));
        }
        client_pn++;
        // The application gives the rest of the answer, up to the room of the queue
        while (put < octets)
        {
            char part[512];
            embed_word n = 0u;
            for (; n < EMBED_SIZEOF(part) && put + n < octets; n++)
            {
                part[n] = octet_at(put + n);
            }
            const embed_word took = queue_stream(0u, part, n, (embed_bool)(put + n == octets));
            put += took;
            if (took < n)
            {
                break;
            }
        }
        // The server sends what its window permits, and the path can lose each datagram
        for (embed_u64 pn = g_qc.space[QUIC_ENC_APP].next_pn; send_app() > 0u; pn = g_qc.space[QUIC_ENC_APP].next_pn)
        {
            TEST_ASSERT_TRUE(in_flight(&g_qc) <= QUIC_WINDOW_MOST);
            seed = seed * 1103515245u + 12345u;
            if (one_in != 0u && (seed >> 16) % one_in == 0u)
            {
                continue;
            }
            embed_word i = 0u;
            while (way[i].used)
            {
                i++;
                TEST_ASSERT_TRUE(i < 64u);
            }
            way[i] = (OnTheWay){.due_ms = now + 40u, .len = g_plain_len, .pn = pn, .used = EMBED_TRUE};
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = way[i].plain, .src = g_plain, .bytes = g_plain_len);
        }
    }
    TEST_FAIL_MESSAGE("the answer did not come to its end");
    return 0u;
}

// Each octet of a long answer comes to the client, with no loss, with some, and with one packet in four lost.
void test_a_long_answer_over_a_path_with_losses()
{
    static const embed_u32 ONE_IN[4] = {0u, 50u, 10u, 4u};
    static const embed_u32 MOST_MS[4] = {4000u, 5000u, 10000u, 60000u};
    for (embed_word i = 0u; i < 4u; i++)
    {
        for (embed_u32 seed = 1u; seed < (i == 0u ? 2u : 6u); seed++)
        {
            TEST_ASSERT_TRUE(long_answer(200000u, ONE_IN[i], seed) <= MOST_MS[i]);
        }
    }
}

// RFC 9000 sec 9.4: "an endpoint MUST immediately reset the congestion controller and round-trip time estimator for the
// new path to initial values [...] unless the only change in the peer's address is its port number."
void test_s9_4_a_new_address_starts_the_measures_again()
{
    for (embed_word same = 0u; same < 2u; same++)
    {
        embed_u8 asked[8];
        open_app();
        g_away = same != 0u ? HOME : (QuicPeer){.ip = "192.0.2.7", .port = 6000u};
        g_away.port = 6000u;
        g_qc.route.window = 5000u;
        recv_away(0u, PING_ALONE, 1u, EMBED_TRUE);
        TEST_ASSERT_TRUE(questions(&g_away, asked) > 0u);
        answer(1u, asked, EMBED_TRUE);
        TEST_ASSERT_EQUAL_UINT8(1u, g_qc.path_good);
        TEST_ASSERT_EQUAL_UINT32(same != 0u ? 5000u : QUIC_WINDOW_START, g_qc.route.window);
        TEST_ASSERT_EQUAL(same != 0u, g_qc.route.known);
    }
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
    QuicConnV.timeout_args.now_ms = 1000 + LONG_MS + 1;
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
        time_is(now + 3u * pto_base(&g_qc) - 1u);
        TEST_ASSERT_TRUE(g_qc.phase_old);
        time_is(now + 3u * pto_base(&g_qc));
        TEST_ASSERT_FALSE(g_qc.phase_old);
        now += 10u * LONG_MS;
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
    time_is(1000u + 100u * LONG_MS);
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

// RFC 9114 sec 6.2.1: a client that ends a control stream of the server gets the error of the application. An engine
// with no callback for it goes on.
void test_a_stop_of_a_control_stream_with_no_callback()
{
    embed_u8 fr[32];
    open_app();
    g_qc.cb.on_stream_closed = EMBED_NULL;
    embed_word at = QuicVarint.encode(quic_varint_work, fr, EMBED_SIZEOF(fr), QUIC_FT_STOP_SENDING);
    at += QuicVarint.encode(quic_varint_work, fr + at, EMBED_SIZEOF(fr) - at, 3u);
    at += QuicVarint.encode(quic_varint_work, fr + at, EMBED_SIZEOF(fr) - at, 0u);
    (void)queue_stream(3u, "s", 1u, EMBED_FALSE);
    recv_app(0u, fr, at);
    TEST_ASSERT_FALSE(g_qc.close_queued);
    TEST_ASSERT_EQUAL_UINT(0u, g_closed_count);
}

// RFC 9000 sec 13.3: an ACK of an empty end of a stream, and one of a RESET_STREAM with no data before it. Each one
// leaves no copy to send. An ACK for an entry that now has a new stream changes nothing.
void test_an_ack_of_a_stream_with_no_data()
{
    open_app();
    while (send_app() > 0u)
    {
    }
    recv_stream(0u, 0u, 0u, "GE", 2u, EMBED_TRUE);
    (void)queue_stream(0u, "", 0u, EMBED_TRUE);
    TEST_ASSERT_TRUE(send_app() > 0u);
    recv_ack(1u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0u);
    TEST_ASSERT_EQUAL_UINT64(0u, g_closed_id);

    embed_u8 fr[32];
    recv_stream(2u, 4u, 0u, "GE", 2u, EMBED_FALSE);
    recv_app(3u, fr, QuicFrame.build_reset_stream(quic_frame_work, fr, EMBED_SIZEOF(fr), 4u, 0x10cu, 7u));
    TEST_ASSERT_TRUE(send_app() > 0u);
    recv_ack(4u, g_qc.space[QUIC_ENC_APP].next_pn - 1u, 0u);
    TEST_ASSERT_FALSE(g_qc.close_queued);

    static const QuicPnTaken OF_ALL = {.has = {.streams = 0xFFFFFFFFu}};
    (void)queue_stream(3u, "s", 1u, EMBED_FALSE); // it has data, and no packet has it yet
    drop_copies(&g_qc, QUIC_ENC_APP, &OF_ALL);
    TEST_ASSERT_FALSE(g_qc.close_queued);
}

// RFC 9000 sec 7.2: "if subsequent Initial packets include a different Source Connection ID, they MUST be discarded".
// The ID can have another length.
void test_rfc9000_s7_2_a_source_id_of_another_length()
{
    static const embed_u8 OTHER[3] = {1u, 2u, 3u};
    static embed_u8 dg[1500];
    static const embed_u8 PING_ONLY[1] = {0x01u};
    fill();
    QuicInitialSecrets init;
    embed_u8 ch[1024];
    embed_word ch_len = 0u;
    feed_client_initial(&g_qc, EMBED_NULL, &init, ch, &ch_len);
    const embed_i64 before = g_qc.space[QUIC_ENC_INITIAL].rx.largest;
    QuicConnV.bind.b = g_qc_b;
    QuicConnV.recv_args.datagram = dg;
    QuicConnV.recv_args.len = build_long(dg, EMBED_SIZEOF(dg), QUIC_LP_INITIAL, ODCID, EMBED_SIZEOF(ODCID), OTHER,
                                         EMBED_SIZEOF(OTHER), 5u, &init.client, PING_ONLY, 1u);
    QuicConn.recv(g_qc_ctx);
    TEST_ASSERT_EQUAL_INT64(before, g_qc.space[QUIC_ENC_INITIAL].rx.largest);
}

// RFC 9000 sec 12.2: the packets of one datagram have one Destination Connection ID. The compare reads a packet that
// ends in its ID, one with an ID of another length, and one with other octets.
void test_rfc9000_s12_2_the_ids_of_one_datagram()
{
    embed_u8 first[32] = {0xC0u, 0u, 0u, 0u, 1u, 4u, 9u, 8u, 7u, 6u};
    embed_u8 next[32] = {0xE0u, 0u, 0u, 0u, 1u, 4u, 9u, 8u, 7u, 6u};
    TEST_ASSERT_TRUE(same_id(&g_qc, first, first, 32u));
    TEST_ASSERT_TRUE(same_id(&g_qc, first, next, 32u));
    TEST_ASSERT_FALSE(same_id(&g_qc, first, next, 10u));
    next[5] = 3u;
    TEST_ASSERT_FALSE(same_id(&g_qc, first, next, 32u));
    next[5] = 4u;
    next[9] ^= 1u;
    TEST_ASSERT_FALSE(same_id(&g_qc, first, next, 32u));
    const embed_u8 before = g_qc.scid_len;
    embed_u8 brief[32] = {0x40u, 9u, 8u, 7u, 6u};
    g_qc.scid_len = 4u;
    TEST_ASSERT_TRUE(same_id(&g_qc, first, brief, 32u));
    g_qc.scid_len = 5u;
    TEST_ASSERT_FALSE(same_id(&g_qc, first, brief, 32u));
    g_qc.scid_len = before;
}

// RFC 9002 sec 6.2.1: no Probe Timeout runs for the 1-RTT packets before the end of the handshake.
void test_rfc9002_s6_2_1_no_probe_for_early_answers()
{
    open_app();
    (void)queue_stream(3u, "s", 1u, EMBED_FALSE);
    while (send_app() > 0u)
    {
    }
    TEST_ASSERT_TRUE(space_outstanding(&g_qc.space[QUIC_ENC_APP]));
    g_qc.established = EMBED_FALSE;
    g_qc.space[QUIC_ENC_INITIAL].sent_ms = 0u;
    g_qc.now_ms += 60000u;
    const embed_u8 count = g_qc.pto_count;
    recovery_timeout(&g_qc);
    TEST_ASSERT_EQUAL_UINT8(count, g_qc.pto_count);
    const QuicPnContent early = {.control = 1u};
    const QuicPnSent hello = {.pn = 0u, .has = early, .at_ms = 0u, .size = 100u};
    pn_sent(&g_qc.space[QUIC_ENC_HANDSHAKE].tx, &hello);
    g_qc.space[QUIC_ENC_HANDSHAKE].discarded = EMBED_FALSE;
    g_qc.space[QUIC_ENC_HANDSHAKE].sent_ms = 0u;
    recovery_timeout(&g_qc);
    TEST_ASSERT_TRUE(g_qc.space[QUIC_ENC_HANDSHAKE].probe);
    TEST_ASSERT_FALSE(g_qc.space[QUIC_ENC_APP].probe);
}
