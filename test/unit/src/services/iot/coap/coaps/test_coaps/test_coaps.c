// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "dtls_second_hello.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h"
#include "network_drivers/presentation/security/dtls/dtls_handshake/dtls_handshake.h"
#include "network_drivers/presentation/security/dtls/dtls_record/dtls_record.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "server/core/worker/worker.h"
#include "services/iot/coap/coap/coap.h"
#include "services/iot/coap/coaps/coaps.h"
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/crypto/cipher/aes.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

static embed_u8 dtls_server_work[16]; // the borrow an entry takes; DtlsServer never reads it

static embed_u8 dtls_handshake_work[16]; // the borrow an entry takes; DtlsHandshake never reads it

static embed_u8 dtls_record_work[16]; // the borrow an entry takes; DtlsRecord never reads it

static embed_u8 coaps_work[16]; // the borrow an entry takes; Coaps never reads it

static embed_u8 tw[4096];
static embed_u8 tw_tr[4096];

static const embed_u8 SERVER_ED_SEED[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static const embed_u8 SERVER_X25519_PRIV[32] = {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11};
static const embed_u8 SERVER_RANDOM[32] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA,
                                           0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5,
                                           0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF};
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

void setUp()
{
    Coap.reset(protocore_coap_span());
    CoapV.resource.path = "/temp";
    CoapV.resource.methods = COAP_ALLOW_GET;
    CoapV.resource.handler = h_temp;
    Coap.add_resource(protocore_coap_span());
}
void tearDown()
{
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

static embed_word build_client_hello(embed_u8 *out, const embed_u8 client_pub[32])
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

static embed_word ct_record_len(const embed_u8 *rec, embed_word avail)
{
    embed_word seq_len = (rec[0] & 0x08) ? 2 : 1;
    embed_word o = 1 + seq_len + 2;
    embed_word enc = ((embed_word)rec[1 + seq_len] << 8) | rec[1 + seq_len + 1];
    return (o + enc <= avail) ? o + enc : 0;
}

static DtlsConn g_dtls;

static void handshake(DtlsConn *conn, DtlsRecordKeys *cli_app_write, DtlsRecordKeys *cli_app_read)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    // The server side of the connection
    DtlsServerConfig cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cfg)));
    cfg.cert_der = server_ed_pub;
    cfg.cert_len = 32;
    cfg.ed25519_seed = SERVER_ED_SEED;
    cfg.ephemeral_priv = SERVER_X25519_PRIV;
    cfg.server_random = SERVER_RANDOM;
    cfg.cookie_key = SERVER_COOKIE_KEY;
    DtlsServerV.init_args.c = conn;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    // The ClientHello, and the flight that the server gives for it
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    embed_u8 *tr;
    tr = tw_tr;
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tr);
    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 1, (embed_u32)(ch_len - 4), 0, ch + 4,
                                 (embed_u32)(ch_len - 4), ch_frag, EMBED_SIZEOF(ch_frag));
    embed_word ch_fl = dtls_handshake_n;
    embed_u8 ch_rec[320];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, ch_frag,
                                                          ch_fl, ch_rec, EMBED_SIZEOF(ch_rec));
    embed_word ch_rl = dtls_record_n;

    embed_u8 flight[2048];
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = ch_rec;
    DtlsServerV.process_args.len = ch_rl;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fl = DtlsServerV.n;
    TEST_ASSERT_TRUE(fl > 0);

    // The ServerHello is in the clear
    embed_word off = 0;
    DtlsPlaintext pt;
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, (embed_word)fl, &pt);
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    off += rl;
    embed_u8 sh[512];
    embed_word sh_len = frag_to_tls(pt.fragment, pt.frag_len, sh);
    TEST_ASSERT_TRUE(sh_len > 0);
    sha256.take(tr, sh, sh_len);
    embed_u8 server_pub[32];
    TEST_ASSERT_TRUE(sh_keyshare(sh, sh_len, server_pub));

    // The handshake keys come from the shared secret and the transcript
    embed_u8 ecdhe[32];
    (void)x25519.shared(tw, CLIENT_X25519_PRIV, server_pub, ecdhe);
    Tls13KeySchedule cks;
    embed_u8 h[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    static embed_u8 ks_store_236[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_236;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13KsV.step.ch_sh_hash = h;
    Tls13Ks.handshake(EMBED_NULL);
    DtlsRecordKeys srv_read;
    DtlsRecord.keys_derive(dtls_record_work, &srv_read, DTLS_CIPHER_AES_128_GCM_SHA256, 2, cks.s + TLS13_KS_SERVER_HS);

    // Each protected message of the flight goes into the transcript
    embed_u64 exp_seq = 0;
    while (off < (embed_word)fl)
    {
        embed_word crl = ct_record_len(flight + off, (embed_word)fl - off);
        TEST_ASSERT_TRUE(crl > 0);
        embed_u8 inner[512];
        DtlsCiphertext info;
        embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &srv_read, exp_seq, flight + off, crl, inner,
                                                         EMBED_SIZEOF(inner), &info, EMBED_NULL, 0);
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
    dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, cfin[0], 2, (embed_u32)(cfin_len - 4), 0, cfin + 4,
                                                (embed_u32)(cfin_len - 4), cfin_frag, EMBED_SIZEOF(cfin_frag));
    embed_word cff = dtls_handshake_n;
    embed_u8 cfin_rec[128];
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &cli_write, 0, PROTOCORE_DTLS_CT_HANDSHAKE, cfin_frag, cff,
                                       cfin_rec, EMBED_SIZEOF(cfin_rec), EMBED_NULL, 0);
    embed_word cfr = dtls_record_n;
    embed_u8 out2[64];
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = cfin_rec;
    DtlsServerV.process_args.len = cfr;
    DtlsServerV.process_args.out = out2;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out2);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    DtlsServerV.established_args.c = conn;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);

    // The keys of the client for the application data
    DtlsRecord.keys_derive(dtls_record_work, cli_app_read, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           cks.s + TLS13_KS_SERVER_AP);
    DtlsRecord.keys_derive(dtls_record_work, cli_app_write, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           cks.s + TLS13_KS_CLIENT_AP);
}

void test_coap_over_dtls(void)
{
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);

    const embed_u8 coap_get[] = {0x40, 0x01, 0x12, 0x34, 0xB4, 't', 'e', 'm', 'p'};
    embed_u8 app_rec[128];
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &cli_app_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, coap_get,
                           EMBED_SIZEOF(coap_get), app_rec, EMBED_SIZEOF(app_rec), EMBED_NULL, 0);
    embed_word ar = dtls_record_n;
    TEST_ASSERT_TRUE(ar > 0);

    embed_u8 out[256];
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = app_rec;
    CoapsV.dgram.len = ar;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    int on = CoapsV.i32;
    TEST_ASSERT_TRUE(on > 0);

    embed_u8 coap_resp[256];
    DtlsCiphertext info;
    embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &cli_app_read, 1, out, (embed_word)on, coap_resp,
                                                     EMBED_SIZEOF(coap_resp), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_APPLICATION_DATA, info.content_type);

    TEST_ASSERT_TRUE(info.pt_len >= 6);
    TEST_ASSERT_EQUAL_UINT8(0x60, coap_resp[0] & 0xF0);
    TEST_ASSERT_EQUAL_UINT8(0x45, coap_resp[1]);
    TEST_ASSERT_EQUAL_UINT8(0x12, coap_resp[2]);
    TEST_ASSERT_EQUAL_UINT8(0x34, coap_resp[3]);

    TEST_ASSERT_EQUAL_MEMORY("hi", coap_resp + info.pt_len - 2, 2);
}

// A record gets no answer when the secure pool has no room for its request, or for its response. The record stays new.
// Thus the same record gets its answer when the pool has room.
void test_a_record_with_no_room_gets_no_answer(void)
{
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);
    const embed_u8 coap_get[] = {0x40, 0x01, 0x12, 0x34, 0xB4, 't', 'e', 'm', 'p'};
    embed_u8 app_rec[128];
    embed_u8 out[256];
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = app_rec;
    CoapsV.dgram.len =
        DtlsRecord.protect(dtls_record_work, &cli_app_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, coap_get,
                           EMBED_SIZEOF(coap_get), app_rec, EMBED_SIZEOF(app_rec), EMBED_NULL, 0);
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);

    // Room for no message, and then room for one message.
    static const embed_word ROOM[] = {512u, 1500u};
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    for (embed_word i = 0u; i < EMBED_SIZEOF(ROOM) / EMBED_SIZEOF(ROOM[0]); i++)
    {
        void *const hog = guard->temporary_buf_alloc(guard->buf_available() - ROOM[i], protocore_secure_owner());
        TEST_ASSERT_NOT_NULL(hog);
        Coaps.process(coaps_work);
        guard->buf_release(hog, protocore_secure_owner());
        TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
    }
    Coaps.process(coaps_work);
    TEST_ASSERT_TRUE(CoapsV.i32 > 0);
}

void test_coap_over_dtls_replay_dropped(void)
{
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);

    const embed_u8 coap_get[] = {0x40, 0x01, 0x12, 0x34, 0xB4, 't', 'e', 'm', 'p'};
    embed_u8 app_rec[128];
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &cli_app_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, coap_get,
                           EMBED_SIZEOF(coap_get), app_rec, EMBED_SIZEOF(app_rec), EMBED_NULL, 0);
    embed_word ar = dtls_record_n;
    embed_u8 out[256];
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = app_rec;
    CoapsV.dgram.len = ar;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_TRUE(CoapsV.i32 > 0);
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = app_rec;
    CoapsV.dgram.len = ar;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
}

// Seal one record of the client behind the @p at octets of @p dgram. The result is the new length.
static embed_word record_add(DtlsRecordKeys *keys, embed_u64 seq, embed_u8 type, const embed_u8 *body, embed_word len,
                             embed_u8 *dgram, embed_word at)
{
    const embed_word whole =
        DtlsRecord.protect(dtls_record_work, keys, seq, type, body, len, dgram + at, 256u - at, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(whole > 0u);
    return at + whole;
}

static embed_word coaps_answers(const embed_u8 *dgram, embed_word len, embed_u8 *out, embed_word cap)
{
    embed_word sent = 0u;
    // Each call answers as many records as one datagram has room for, and the next call takes the rest.
    for (embed_word at = 0u; at < len; at += CoapsV.dgram.taken)
    {
        CoapsV.conn = &g_dtls;
        CoapsV.dgram.data = dgram + at;
        CoapsV.dgram.len = len - at;
        CoapsV.dgram.out = out + sent;
        CoapsV.dgram.out_cap = cap - sent;
        Coaps.process(coaps_work);
        TEST_ASSERT_TRUE(CoapsV.i32 >= 0);
        TEST_ASSERT_TRUE(CoapsV.dgram.taken > 0u);
        sent += (embed_word)CoapsV.i32; // explicit cast: it is not below 0
    }
    return sent;
}

// RFC 9147 sec 4.3: a datagram can have more than one record. Each one counts. The answer has the CoAP response, then
// the ACK and the KeyUpdate that the client asked for (sec 8). A record of the handshake epoch can come behind them.
void test_a_datagram_of_more_records(void)
{
    static const embed_u8 GET[] = {0x40, 0x01, 0x12, 0x34, 0xB4, 't', 'e', 'm', 'p'};
    static const embed_u8 ASKS[1] = {1u};
    static const embed_u8 EXPECTED[4] = {PROTOCORE_DTLS_CT_APPLICATION_DATA, PROTOCORE_DTLS_CT_ACK,
                                         PROTOCORE_DTLS_CT_HANDSHAKE, PROTOCORE_DTLS_CT_APPLICATION_DATA};
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);
    embed_u8 update[32];
    const embed_word update_len =
        DtlsHandshake.frag_build(dtls_handshake_work, 24u, (embed_u16)(g_dtls.next_recv_msg_seq + 1u), 1u, 0u, ASKS, 1u,
                                 update, EMBED_SIZEOF(update));
    embed_u8 dgram[256] = {0};
    embed_word len =
        record_add(&cli_app_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, GET, EMBED_SIZEOF(GET), dgram, 0u);
    len = record_add(&cli_app_write, 1, PROTOCORE_DTLS_CT_HANDSHAKE, update, update_len, dgram, len);
    len = record_add(&cli_app_write, 2, PROTOCORE_DTLS_CT_APPLICATION_DATA, GET, EMBED_SIZEOF(GET), dgram, len);
    dgram[len] = 0x26; // A record of epoch 2 that does not open
    len += 24u;

    embed_u8 out[512];
    const embed_word sent = coaps_answers(dgram, len, out, EMBED_SIZEOF(out));
    embed_word at = 0u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(EXPECTED); i++)
    {
        embed_u8 plain[128];
        DtlsCiphertext info;
        const embed_word whole = ct_record_len(out + at, sent - at);
        TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &cli_app_read, i + 1u, out + at, whole, plain,
                                              EMBED_SIZEOF(plain), &info, EMBED_NULL, 0));
        TEST_ASSERT_EQUAL_UINT8(EXPECTED[i], info.content_type);
        at += whole;
    }
    TEST_ASSERT_EQUAL_size_t(sent, at);
}

// A record that breaks a rule ends the connection, and the datagram has no answer. One whose header has no end gets
// none also, and the connection goes on.
void test_a_datagram_that_ends_the_connection(void)
{
    static const embed_u8 CUT[1] = {0x2Fu};
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);
    embed_u8 dgram[256] = {0};
    embed_u8 out[256];
    TEST_ASSERT_EQUAL_size_t(0u, coaps_answers(CUT, 1u, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_DONE, g_dtls.state);
    embed_word len = record_add(&cli_app_write, 0, PROTOCORE_DTLS_CT_HANDSHAKE, CUT, 1u, dgram, 0u);
    len = record_add(&cli_app_write, 1, PROTOCORE_DTLS_CT_APPLICATION_DATA, CUT, 1u, dgram, len);
    CoapsV.dgram.data = dgram;
    CoapsV.dgram.len = len;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
    embed_u8 plain[32];
    DtlsCiphertext info;
    TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &cli_app_read, 1u, out, (embed_word)CoapsV.i32, plain,
                                          EMBED_SIZEOF(plain), &info, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, info.content_type);
    TEST_ASSERT_EQUAL_UINT8(50u, plain[1]); // decode_error
    CoapsV.dgram.data = dgram + CoapsV.dgram.taken;
    CoapsV.dgram.len = len - CoapsV.dgram.taken;
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_INT(-1, CoapsV.i32);
}

void test_coaps_no_coap_response(void)
{
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);

    const embed_u8 coap_ack[] = {0x60, 0x00, 0x12, 0x34};
    embed_u8 app_rec[128];
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &cli_app_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, coap_ack,
                           EMBED_SIZEOF(coap_ack), app_rec, EMBED_SIZEOF(app_rec), EMBED_NULL, 0);
    embed_word ar = dtls_record_n;
    TEST_ASSERT_TRUE(ar > 0);

    embed_u8 out[256];
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = app_rec;
    CoapsV.dgram.len = ar;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
}

void test_coaps_non_app_record(void)
{
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);

    embed_u8 out[256];
    embed_u8 byte[1] = {0x16};
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = byte;
    CoapsV.dgram.len = 0;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = byte;
    CoapsV.dgram.len = 1;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
}

void test_coaps_wrong_epoch_record(void)
{
    DtlsRecordKeys cli_app_write, cli_app_read;
    handshake(&g_dtls, &cli_app_write, &cli_app_read);

    embed_u8 rec[24];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (rec), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(rec)));
    rec[0] = 0x22;

    embed_u8 out[64];
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = rec;
    CoapsV.dgram.len = EMBED_SIZEOF(rec);
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
}

void test_coaps_forwards_handshake(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    DtlsServerConfig cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cfg)));
    cfg.cert_der = server_ed_pub;
    cfg.cert_len = 32;
    cfg.ed25519_seed = SERVER_ED_SEED;
    cfg.ephemeral_priv = SERVER_X25519_PRIV;
    cfg.server_random = SERVER_RANDOM;
    cfg.cookie_key = SERVER_COOKIE_KEY;
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tw_tr);
    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 1, (embed_u32)(ch_len - 4), 0, ch + 4,
                                 (embed_u32)(ch_len - 4), ch_frag, EMBED_SIZEOF(ch_frag));
    embed_word ch_fl = dtls_handshake_n;
    embed_u8 ch_rec[320];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, ch_frag,
                                                          ch_fl, ch_rec, EMBED_SIZEOF(ch_rec));
    embed_word ch_rl = dtls_record_n;

    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);
    embed_u8 flight[2048];
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = ch_rec;
    CoapsV.dgram.len = ch_rl;
    CoapsV.dgram.out = flight;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(flight);
    Coaps.process(coaps_work);
    int fl = CoapsV.i32;
    TEST_ASSERT_TRUE(fl > 0);
}

void test_aes256_key_expand_kat(void)
{
    static const embed_u8 key[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                     0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                                     0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static const embed_u8 pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    static const embed_u8 expect_ct[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                           0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};
    EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 aes_work[IDEMIP_AES_WORK_BYTES];
    TEST_ASSERT_TRUE(aes.key(aes_work, key, EMBED_SIZEOF(key)));
    embed_u8 ct[16];
    aes.encrypt(aes_work, pt, ct, 1u);
    TEST_ASSERT_EQUAL_MEMORY(expect_ct, ct, 16);
}

// A call with no connection, no datagram or no room for the answer does nothing.
void test_a_call_that_is_not_whole(void)
{
    static const embed_u8 DATA[1] = {0x2Fu};
    embed_u8 out[16];
    for (embed_word i = 0u; i < 3u; i++)
    {
        CoapsV.conn = i == 0u ? EMBED_NULL : &g_dtls;
        CoapsV.dgram.data = i == 1u ? EMBED_NULL : DATA;
        CoapsV.dgram.len = 1u;
        CoapsV.dgram.out = i == 2u ? EMBED_NULL : out;
        CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
        CoapsV.i32 = 7;
        Coaps.process(coaps_work);
        TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
        TEST_ASSERT_EQUAL_size_t(1u, CoapsV.dgram.taken);
    }
}

// An outbound datagram with room for one more answer takes it. With no room, the call stops in front of the next
// request, also when it wrote nothing.
void test_the_room_for_the_next_answer(void)
{
    static const embed_u8 GET[] = {0x40, 0x01, 0x12, 0x34, 0xB4, 't', 'e', 'm', 'p'};
    static const embed_u8 NO_NUMBERS[2] = {0u, 0u};
    static embed_u8 out[4096];
    DtlsRecordKeys cli_app_write, cli_app_read;
    embed_u8 dgram[256] = {0};
    handshake(&g_dtls, &cli_app_write, &cli_app_read);
    embed_word len =
        record_add(&cli_app_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, GET, EMBED_SIZEOF(GET), dgram, 0u);
    len = record_add(&cli_app_write, 1, PROTOCORE_DTLS_CT_APPLICATION_DATA, GET, EMBED_SIZEOF(GET), dgram, len);
    CoapsV.conn = &g_dtls;
    CoapsV.dgram.data = dgram;
    CoapsV.dgram.len = len;
    CoapsV.dgram.out = out;
    CoapsV.dgram.out_cap = EMBED_SIZEOF(out);
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_size_t(len, CoapsV.dgram.taken);
    const embed_word one = ct_record_len(out, (embed_word)CoapsV.i32);
    TEST_ASSERT_TRUE((embed_word)CoapsV.i32 > one);

    len = record_add(&cli_app_write, 2, PROTOCORE_DTLS_CT_ACK, NO_NUMBERS, EMBED_SIZEOF(NO_NUMBERS), dgram, 0u);
    const embed_word first = len;
    len = record_add(&cli_app_write, 3, PROTOCORE_DTLS_CT_APPLICATION_DATA, GET, EMBED_SIZEOF(GET), dgram, len);
    CoapsV.dgram.len = len;
    CoapsV.dgram.out_cap = 64u;
    Coaps.process(coaps_work);
    TEST_ASSERT_EQUAL_INT(0, CoapsV.i32);
    TEST_ASSERT_EQUAL_size_t(first, CoapsV.dgram.taken);
}
