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
#include "server/clock/clock.h"
#include "server/core/worker/worker.h"
#include "src/crypto/aead/aes_gcm.h" // aes_gcm: the AEAD of the records
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"
#include "src/sha256.h"

#include <unity.h>

static embed_u8 tls13_msg_work[16]; // the borrow an entry takes; Tls13Msg never reads it

static embed_u8 dtls_server_work[16]; // the borrow an entry takes; DtlsServer never reads it

static embed_u8 dtls_handshake_work[16]; // the borrow an entry takes; DtlsHandshake never reads it

static embed_u8 dtls_record_work[16]; // the borrow an entry takes; DtlsRecord never reads it

static embed_u8 tw[4096];
static embed_u8 tw_h1[4096];
static embed_u8 tw_t[4096];
static embed_u8 tw_tr[4096];

// The outcome of the last call of the AEAD.
static embed_bool g_aead_ok;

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
    TEST_ASSERT_EQUAL_MEMORY(c1, c2, EMBED_SIZEOF(c1));
    TEST_ASSERT_EQUAL_MEMORY(t1, t2, EMBED_SIZEOF(t1));
}

static embed_u32 g_ms = 0;
static embed_u32 test_clock()
{
    return g_ms;
}

// Move the time as one pass of the service does. The source moves first, and then one read sets Clock.ms, which each
// reader in the library uses. Clock.set_ms sets the source alone. Thus g_ms with no read leaves the connection at the
// same time, and no timer ends.
static void advance_ms(embed_u32 by)
{
    g_ms += by;
    Clock.millis(Clock.internal);
}

void setUp()
{
    g_ms = 0;
    Clock.src.fn = test_clock;
    Clock.src.ticks_per_second = 1000;
    Clock.set_ms(Clock.internal);
    Clock.millis(Clock.internal); // set_ms installs the source; this is what stamps Clock.ms from it
}
void tearDown()
{
}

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
static const embed_u8 TEST_PEER_ADDR[6] = {192, 168, 1, 50, 0xC3, 0x50};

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

static embed_word build_client_hello_ex(embed_u8 *out, const embed_u8 client_pub[32], embed_bool with_keyshare,
                                        const embed_u8 *cookie, embed_word cookie_len, const embed_u8 *cid,
                                        embed_word cid_len, embed_bool offer_rpk, embed_u16 group, embed_u16 sigalg)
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
    b16(&b, group);

    b16(&b, 0x000d);
    b16(&b, 0x0004);
    b16(&b, 0x0002);
    b16(&b, sigalg);
    if (!with_keyshare)
    {
        b16(&b, 0x0033); // RFC 8446 sec 9.2: the extension is there, and its list is empty
        b16(&b, 0x0002);
        b16(&b, 0x0000);
    }
    else
    {

        b16(&b, 0x0033);
        b16(&b, 0x0026);
        b16(&b, 0x0024);
        b16(&b, 0x001d);
        b16(&b, 0x0020);
        bmem(&b, client_pub, 32);
    }
    if (cookie && cookie_len)
    {

        b16(&b, 0x002c);
        b16(&b, (embed_u16)(cookie_len + 2));
        b16(&b, (embed_u16)cookie_len);
        bmem(&b, cookie, cookie_len);
    }
    if (cid)
    {

        b16(&b, 0x0036);
        b16(&b, (embed_u16)(1 + cid_len));
        b8(&b, (embed_u8)cid_len);
        bmem(&b, cid, cid_len);
    }
    if (offer_rpk)
    {

        b16(&b, 0x0014);
        b16(&b, 0x0003);
        b8(&b, 0x02);
        b8(&b, 0x00);
        b8(&b, 0x02);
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

static embed_word build_client_hello(embed_u8 *out, const embed_u8 client_pub[32])
{
    return build_client_hello_ex(out, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                 TLS_GROUP_X25519, TLS_SIG_ED25519);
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

static embed_bool hrr_cookie(const embed_u8 *sh, embed_word len, embed_u8 *cookie_out, embed_word *cookie_len)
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
        if (et == 0x002c && el >= 2)
        {
            embed_word cl = (embed_word)((sh[o] << 8) | sh[o + 1]);
            if (cl + 2 > el || o + 2 + cl > len)
            {
                return EMBED_FALSE;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cookie_out), .src = (sh + o + 2), .bytes = (cl));
            *cookie_len = cl;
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

static embed_bool ee_has_rpk(const embed_u8 *msg, embed_word mlen)
{
    if (mlen < 6)
    {
        return EMBED_FALSE;
    }
    embed_word o = 4;
    embed_word ext_end = o + 2 + ((msg[o] << 8) | msg[o + 1]);
    o += 2;
    while (o + 4 <= ext_end && ext_end <= mlen)
    {
        embed_u16 et = (embed_u16)((msg[o] << 8) | msg[o + 1]);
        embed_u16 el = (embed_u16)((msg[o + 2] << 8) | msg[o + 3]);
        o += 4;
        if (et == 0x0014 && el == 1 && msg[o] == 0x02)
        {
            return EMBED_TRUE;
        }
        o += el;
    }
    return EMBED_FALSE;
}

static const embed_u8 SPKI_PREFIX[12] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

static DtlsConn g_dtls;
static DtlsConn g_dtls2;

// Takes the transcript of the caller and adds to it. No caller reads it after that. Thus this uses the context itself.
static void complete_handshake_from_flight(DtlsConn *conn, embed_u8 *tr, embed_u16 cfin_msg_seq, const embed_u8 *flight,
                                           embed_word fl, const embed_u8 *client_cid, embed_word client_cid_len,
                                           embed_bool expect_rpk, embed_u64 first_seq)
{
    embed_word off = 0;

    // The ServerHello is in the clear, and it has the key share of the server
    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight + off, fl - off, &pt);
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

    // The handshake keys come from the shared secret and the transcript
    embed_u8 ecdhe[32];
    (void)x25519.shared(tw, CLIENT_X25519_PRIV, server_pub, ecdhe);
    Tls13KeySchedule cks;
    embed_u8 h[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    static embed_u8 ks_store_392[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_392;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13KsV.step.ch_sh_hash = h;
    Tls13Ks.handshake(EMBED_NULL);

    DtlsRecordKeys srv_read;
    DtlsRecord.keys_derive(dtls_record_work, &srv_read, DTLS_CIPHER_AES_128_GCM_SHA256, 2, cks.s + TLS13_KS_SERVER_HS);

    // Each protected message of the flight, in its order
    embed_u8 cert_pub[32];
    embed_bool have_cert = EMBED_FALSE;
    embed_u64 exp_seq = first_seq;
    int seen_fin = 0;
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
        TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_HANDSHAKE, info.content_type);

        embed_u8 msg[512];
        embed_word mlen = frag_to_tls(inner, info.pt_len, msg);
        TEST_ASSERT_TRUE(mlen > 0);

        // CertificateVerify: the signature covers the transcript up to the Certificate
        if (msg[0] == 15)
        {
            TEST_ASSERT_TRUE(have_cert);
            embed_u8 h_ch_cert[32];
            EMBED_CALL(proxim.read, ProximusCfg, .dst = h_ch_cert, .at = sha256.finish(tr),
                       .size = (embed_word)IDEMIP_SHA256_LEN);
            embed_u8 content[160];
            Tls13MsgV.cert_verify_content_args.out = content;
            Tls13MsgV.cert_verify_content_args.cap = EMBED_SIZEOF(content);
            Tls13MsgV.cert_verify_content_args.transcript_hash = h_ch_cert;
            Tls13MsgV.cert_verify_content_args.hash_len = 32;
            Tls13MsgV.cert_verify_content_args.is_server = EMBED_TRUE;
            Tls13Msg.cert_verify_content(tls13_msg_work);
            embed_word clen = Tls13MsgV.n;
            TEST_ASSERT_TRUE(clen > 0);
            const embed_u8 *sig = msg + 4 + 2 + 2;
            embed_bool ed25519_ok = ed25519.verify(tw, cert_pub, content, clen, sig);
            TEST_ASSERT_TRUE(ed25519_ok);
        }
        if (msg[0] == 20)
        {
            embed_u8 hcv[32];
            EMBED_CALL(proxim.read, ProximusCfg, .dst = hcv, .at = sha256.finish(tr),
                       .size = (embed_word)IDEMIP_SHA256_LEN);
            embed_u8 expect[32];
            Tls13KsV.bind.ks = &cks;
            Tls13KsV.finished_args.base_secret = cks.s + TLS13_KS_SERVER_HS;
            Tls13KsV.finished_args.transcript_hash = hcv;
            Tls13KsV.finished_args.out = expect;
            Tls13Ks.finished_mac(EMBED_NULL);
            TEST_ASSERT_EQUAL_MEMORY(expect, msg + 4, 32);
            seen_fin = 1;
        }

        if (msg[0] == 8)
        {
            TEST_ASSERT_EQUAL(expect_rpk, ee_has_rpk(msg, mlen));
        }

        sha256.take(tr, msg, mlen);

        // Certificate: the raw key of the server, or its certificate
        if (msg[0] == 11)
        {
            const embed_u8 *cert_data = msg + 4 + 1 + 3 + 3;
            embed_u32 entry_len = (embed_u32)((msg[4 + 1 + 3] << 16) | (msg[4 + 1 + 3 + 1] << 8) | msg[4 + 1 + 3 + 2]);
            if (expect_rpk)
            {
                TEST_ASSERT_EQUAL_UINT32(44, entry_len);
                TEST_ASSERT_EQUAL_MEMORY(SPKI_PREFIX, cert_data, EMBED_SIZEOF(SPKI_PREFIX));
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cert_pub), .src = (cert_data + 12), .bytes = (32));
            }
            else
            {
                TEST_ASSERT_EQUAL_UINT32(32, entry_len);
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (cert_pub), .src = (cert_data), .bytes = (32));
            }
            have_cert = EMBED_TRUE;
        }
    }
    TEST_ASSERT_TRUE(seen_fin);

    // The application secrets, from the transcript up to the Finished of the server
    embed_u8 h_sfin[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h_sfin, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ch_sfin_hash = h_sfin;
    Tls13Ks.master(EMBED_NULL);

    // The Finished of the client, under the handshake keys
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
        DtlsHandshake.frag_build(dtls_handshake_work, cfin[0], cfin_msg_seq, (embed_u32)(cfin_len - 4), 0, cfin + 4,
                                 (embed_u32)(cfin_len - 4), cfin_frag, EMBED_SIZEOF(cfin_frag));
    embed_word cff = dtls_handshake_n;
    embed_u8 cfin_rec[128];
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &cli_write, 0, PROTOCORE_DTLS_CT_HANDSHAKE, cfin_frag, cff,
                                       cfin_rec, EMBED_SIZEOF(cfin_rec), scid_len ? scid : EMBED_NULL, scid_len);
    embed_word cfr = dtls_record_n;

    // The server takes it, and the handshake is complete
    embed_u8 out2[64];
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = cfin_rec;
    DtlsServerV.process_args.len = cfr;
    DtlsServerV.process_args.out = out2;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out2);
    DtlsServer.process(dtls_server_work);
    int r2 = DtlsServerV.n;
    TEST_ASSERT_TRUE(r2 > 0);
    DtlsServerV.established_args.c = conn;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);

    DtlsRecordKeys cli_app_read;
    DtlsRecordKeys cli_app_write;
    DtlsRecord.keys_derive(dtls_record_work, &cli_app_read, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           cks.s + TLS13_KS_SERVER_AP);
    DtlsRecord.keys_derive(dtls_record_work, &cli_app_write, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           cks.s + TLS13_KS_CLIENT_AP);

    // Its answer is an ACK under the application keys
    embed_u8 ack_pt[64];
    DtlsCiphertext ackinfo;
    embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &cli_app_read, 0, out2, (embed_word)r2, ack_pt,
                                                     EMBED_SIZEOF(ack_pt), &ackinfo, client_cid, client_cid_len);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ACK, ackinfo.content_type);

    DtlsServerV.app_write_keys_args.c = conn;
    DtlsServer.app_write_keys(dtls_server_work);
    DtlsRecordKeys *const srv_app_write = DtlsServerV.ptr;
    DtlsServerV.app_read_keys_args.c = conn;
    DtlsServer.app_read_keys(dtls_server_work);
    DtlsRecordKeys *const srv_app_read = DtlsServerV.ptr;
    TEST_ASSERT_NOT_NULL(srv_app_write);
    TEST_ASSERT_NOT_NULL(srv_app_read);

    // The two sides have the same application keys
    TEST_ASSERT_EQUAL_MEMORY(cli_app_read.iv, srv_app_write->iv, 12);
    TEST_ASSERT_EQUAL_MEMORY(cli_app_write.iv, srv_app_read->iv, 12);
    assert_ctx_match(cli_app_read.gcm, srv_app_write->gcm);
    assert_ctx_match(cli_app_write.gcm, srv_app_read->gcm);

    // A second copy of the Finished gets an ACK again
    embed_u8 cfin_rec2[128];
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &cli_write, 1, PROTOCORE_DTLS_CT_HANDSHAKE, cfin_frag, cff,
                                       cfin_rec2, EMBED_SIZEOF(cfin_rec2), scid_len ? scid : EMBED_NULL, scid_len);
    embed_word cfr2 = dtls_record_n;
    embed_u8 out3[64];
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = cfin_rec2;
    DtlsServerV.process_args.len = cfr2;
    DtlsServerV.process_args.out = out3;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out3);
    DtlsServer.process(dtls_server_work);
    int r3 = DtlsServerV.n;
    TEST_ASSERT_TRUE(r3 > 0);
    DtlsServerV.established_args.c = conn;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
    embed_u8 ack_pt3[64];
    DtlsCiphertext ackinfo3;
    dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &cli_app_read, 1, out3, (embed_word)r3, ack_pt3,
                                          EMBED_SIZEOF(ack_pt3), &ackinfo3, client_cid, client_cid_len);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ACK, ackinfo3.content_type);
}

static void server_cfg(DtlsServerConfig *cfg, const embed_u8 server_ed_pub[32])
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (cfg), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*cfg)));
    cfg->cert_der = server_ed_pub;
    cfg->cert_len = 32;
    cfg->ed25519_seed = SERVER_ED_SEED;
    cfg->ephemeral_priv = SERVER_X25519_PRIV;
    cfg->server_random = SERVER_RANDOM;
    cfg->cookie_key = SERVER_COOKIE_KEY;
}

void test_full_handshake(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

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
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = ch_rec;
    DtlsServerV.process_args.len = ch_rl;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fl = DtlsServerV.n;
    TEST_ASSERT_TRUE(fl > 0);

    complete_handshake_from_flight(&g_dtls, tr, 2, flight, (embed_word)fl, EMBED_NULL, 0, EMBED_FALSE, 0);
}

void test_full_handshake_rpk(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello_ex(ch, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_TRUE,
                                              TLS_GROUP_X25519, TLS_SIG_ED25519);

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
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = ch_rec;
    DtlsServerV.process_args.len = ch_rl;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fl = DtlsServerV.n;
    TEST_ASSERT_TRUE(fl > 0);

    complete_handshake_from_flight(&g_dtls, tr, 2, flight, (embed_word)fl, EMBED_NULL, 0, EMBED_TRUE, 0);
}

void test_cid_handshake(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    const embed_u8 client_cid[3] = {0xC1, 0xC2, 0xC3};
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello_ex(ch, client_pub, EMBED_TRUE, EMBED_NULL, 0, client_cid,
                                              EMBED_SIZEOF(client_cid), EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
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
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = ch_rec;
    DtlsServerV.process_args.len = ch_rl;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fl = DtlsServerV.n;
    TEST_ASSERT_TRUE(fl > 0);

    DtlsPlaintext sh_pt;
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, (embed_word)fl, &sh_pt);
    embed_word shrl = dtls_record_n;
    TEST_ASSERT_TRUE(shrl > 0);
    const embed_u8 *ep2 = flight + shrl;
    TEST_ASSERT_TRUE((ep2[0] & 0x10) != 0);
    TEST_ASSERT_EQUAL_MEMORY(client_cid, ep2 + 1, EMBED_SIZEOF(client_cid));

    complete_handshake_from_flight(&g_dtls, tr, 2, flight, (embed_word)fl, client_cid, EMBED_SIZEOF(client_cid),
                                   EMBED_FALSE, 0);
}

void test_hrr_group_renegotiation(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = TEST_PEER_ADDR;
    DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(TEST_PEER_ADDR);
    DtlsServer.init(dtls_server_work);

    // A ClientHello with no key share that the server takes
    embed_u8 ch1[256];
    embed_word ch1_len = build_client_hello_ex(ch1, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                               TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 f1[300];
    embed_word dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, ch1[0], 0, (embed_u32)(ch1_len - 4), 0,
                                                           ch1 + 4, (embed_u32)(ch1_len - 4), f1, EMBED_SIZEOF(f1));
    embed_word f1l = dtls_handshake_n;
    embed_u8 r1[320];
    embed_word dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, f1, f1l, r1, EMBED_SIZEOF(r1));
    embed_word r1l = dtls_record_n;

    // The answer is a HelloRetryRequest with a cookie
    embed_u8 hrr_flight[512];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = r1;
    DtlsServerV.process_args.len = r1l;
    DtlsServerV.process_args.out = hrr_flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(hrr_flight);
    DtlsServer.process(dtls_server_work);
    int hf = DtlsServerV.n;
    TEST_ASSERT_TRUE(hf > 0);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);

    DtlsPlaintext pt;
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, hrr_flight, (embed_word)hf, &pt);
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 hrr[512];
    embed_word hrr_len = frag_to_tls(pt.fragment, pt.frag_len, hrr);
    TEST_ASSERT_TRUE(hrr_len > 0);
    TEST_ASSERT_EQUAL_UINT8(0x02, hrr[0]);
    TEST_ASSERT_EQUAL_MEMORY(protocore_tls13_hrr_random, hrr + 4 + 2, 32);
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_word cookie_len = 0;
    TEST_ASSERT_TRUE(hrr_cookie(hrr, hrr_len, cookie, &cookie_len));
    TEST_ASSERT_TRUE(cookie_len > 0);

    // The transcript starts with the hash of the first ClientHello (RFC 8446 sec 4.4.1)
    embed_u8 ch1_hash[32];
    embed_u8 *h1;
    h1 = tw_h1;
    sha256.begin(h1);
    sha256.take(h1, ch1, ch1_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ch1_hash, .at = sha256.finish(h1),
               .size = (embed_word)IDEMIP_SHA256_LEN);

    embed_u8 *tr;
    tr = tw_tr;
    sha256.begin(tr);
    embed_u8 mh[36];
    Tls13MsgV.build_message_hash_args.out = mh;
    Tls13MsgV.build_message_hash_args.cap = EMBED_SIZEOF(mh);
    Tls13MsgV.build_message_hash_args.ch1_hash = ch1_hash;
    Tls13Msg.build_message_hash(tls13_msg_work);
    embed_word mhl = Tls13MsgV.n;
    TEST_ASSERT_TRUE(mhl > 0);
    sha256.take(tr, mh, mhl);
    sha256.take(tr, hrr, hrr_len);

    // The second ClientHello has the key share and the cookie
    embed_u8 ch2[320];
    embed_word ch2_len = build_client_hello_ex(ch2, client_pub, EMBED_TRUE, cookie, cookie_len, EMBED_NULL, 0,
                                               EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    sha256.take(tr, ch2, ch2_len);

    embed_u8 f2[380];
    dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, ch2[0], 1, (embed_u32)(ch2_len - 4), 0, ch2 + 4,
                                                (embed_u32)(ch2_len - 4), f2, EMBED_SIZEOF(f2));
    embed_word f2l = dtls_handshake_n;
    embed_u8 r2[420];
    dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 1, f2, f2l, r2, EMBED_SIZEOF(r2));
    embed_word r2l = dtls_record_n;

    embed_u8 flight[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = r2;
    DtlsServerV.process_args.len = r2l;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fl = DtlsServerV.n;
    TEST_ASSERT_TRUE(fl > 0);

    complete_handshake_from_flight(&g_dtls, tr, 2, flight, (embed_word)fl, EMBED_NULL, 0, EMBED_FALSE, 0);
}

void test_hrr_retry_without_cookie_rejected(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = TEST_PEER_ADDR;
    DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(TEST_PEER_ADDR);
    DtlsServer.init(dtls_server_work);

    embed_u8 ch1[256];
    embed_word ch1_len = build_client_hello_ex(ch1, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                               TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 f1[300];
    embed_word dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, ch1[0], 0, (embed_u32)(ch1_len - 4), 0,
                                                           ch1 + 4, (embed_u32)(ch1_len - 4), f1, EMBED_SIZEOF(f1));
    embed_word f1l = dtls_handshake_n;
    embed_u8 r1[320];
    embed_word dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, f1, f1l, r1, EMBED_SIZEOF(r1));
    embed_word r1l = dtls_record_n;
    embed_u8 hrr_flight[512];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = r1;
    DtlsServerV.process_args.len = r1l;
    DtlsServerV.process_args.out = hrr_flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(hrr_flight);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);

    embed_u8 ch2[320];
    embed_word ch2_len = build_client_hello_ex(ch2, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                               TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 f2[380];
    dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, ch2[0], 1, (embed_u32)(ch2_len - 4), 0, ch2 + 4,
                                                (embed_u32)(ch2_len - 4), f2, EMBED_SIZEOF(f2));
    embed_word f2l = dtls_handshake_n;
    embed_u8 r2[420];
    dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 1, f2, f2l, r2, EMBED_SIZEOF(r2));
    embed_word r2l = dtls_record_n;
    embed_u8 out[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = r2;
    DtlsServerV.process_args.len = r2l;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(47, DtlsServerV.value);
}

void test_reject_no_tls13(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);

    for (embed_word i = 0; i + 1 < ch_len; i++)
    {
        if (ch[i] == 0xFE && ch[i + 1] == 0xFC)
        {
            ch[i + 1] = 0xFD;
            break;
        }
    }
    embed_u8 frag[300], rec[320], out[1024];
    embed_word dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 0, (embed_u32)(ch_len - 4), 0,
                                                           ch + 4, (embed_u32)(ch_len - 4), frag, EMBED_SIZEOF(frag));
    embed_word fl = dtls_handshake_n;
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, frag, fl,
                                                          rec, EMBED_SIZEOF(rec));
    embed_word rl = dtls_record_n;
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(70, DtlsServerV.value);
}

static int drive_server_flight(DtlsConn *conn, DtlsServerConfig *cfg, embed_u8 **tr, embed_u8 *flight,
                               embed_word flight_cap)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    DtlsServerV.init_args.c = conn;
    DtlsServerV.init_args.cfg = cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    *tr = tw_tr; // not tw: each other call here works in that one, and the next call writes over the transcript
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, *tr);
    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 1, (embed_u32)(ch_len - 4), 0, ch + 4,
                                 (embed_u32)(ch_len - 4), ch_frag, EMBED_SIZEOF(ch_frag));
    embed_word ch_fl = dtls_handshake_n;
    embed_u8 ch_rec[320];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, ch_frag,
                                                          ch_fl, ch_rec, EMBED_SIZEOF(ch_rec));
    embed_word ch_rl = dtls_record_n;
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = ch_rec;
    DtlsServerV.process_args.len = ch_rl;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = flight_cap;
    DtlsServer.process(dtls_server_work);
    return DtlsServerV.n;
}

void test_pto_retransmit_and_recovery(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 *tr;
    embed_u8 flight[2048];
    int fl = drive_server_flight(&g_dtls, &cfg, &tr, flight, EMBED_SIZEOF(flight));
    TEST_ASSERT_TRUE(fl > 0);

    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_DTLS_PTO_INITIAL_MS, DtlsServerV.n);

    embed_u8 rflight[2048];
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = rflight;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(rflight);
    DtlsServer.on_timeout(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);

    advance_ms(PROTOCORE_DTLS_PTO_INITIAL_MS);
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = rflight;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(rflight);
    DtlsServer.on_timeout(dtls_server_work);
    int rfl = DtlsServerV.n;
    TEST_ASSERT_TRUE(rfl > 0);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)(PROTOCORE_DTLS_PTO_INITIAL_MS * 2), DtlsServerV.n);

    // RFC 9147 sec 4.2 makes the nonce of a record from its sequence number. Thus each record of a copy has a new
    // number. The same number again uses an AES-GCM nonce two times under one key. This counts the records of the first
    // flight. The walk below then proves that the numbers of the copy start after them.
    DtlsPlaintext fpt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, (embed_word)fl, &fpt);
    embed_word fskip = dtls_record_n; // the ServerHello goes out in the clear
    TEST_ASSERT_TRUE(fskip > 0);
    embed_u64 sent = 0;
    for (embed_word o = fskip; o < (embed_word)fl;)
    {
        embed_word rl = ct_record_len(flight + o, (embed_word)fl - o, 0);
        TEST_ASSERT_TRUE(rl > 0);
        sent++;
        o += rl;
    }
    TEST_ASSERT_TRUE(sent > 0);
    complete_handshake_from_flight(&g_dtls, tr, 2, rflight, (embed_word)rfl, EMBED_NULL, 0, EMBED_FALSE, sent);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
}

void test_pto_backoff_and_giveup(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 *tr;
    embed_u8 flight[2048], rflight[2048];
    TEST_ASSERT_TRUE(drive_server_flight(&g_dtls, &cfg, &tr, flight, EMBED_SIZEOF(flight)) > 0);

    static const int PTO_MS[8] = {2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000};
    embed_u32 wait = PROTOCORE_DTLS_PTO_INITIAL_MS;
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(1000, DtlsServerV.n);
    for (int i = 0; i < 8; i++)
    {
        advance_ms(wait);
        wait = (embed_u32)PTO_MS[i];
        DtlsServerV.on_timeout_args.c = &g_dtls;
        DtlsServerV.on_timeout_args.out = rflight;
        DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(rflight);
        DtlsServer.on_timeout(dtls_server_work);
        TEST_ASSERT_TRUE(DtlsServerV.n > 0);
        DtlsServerV.timeout_ms_args.c = &g_dtls;
        DtlsServer.timeout_ms(dtls_server_work);
        TEST_ASSERT_EQUAL_INT(PTO_MS[i], DtlsServerV.n);
    }
    advance_ms(wait);
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = rflight;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(rflight);
    DtlsServer.on_timeout(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rflight;
    DtlsServerV.process_args.len = 1;
    DtlsServerV.process_args.out = rflight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(rflight);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
}

void test_pto_ack_cancels_retransmit(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 *tr;
    embed_u8 flight[2048];
    int fl = drive_server_flight(&g_dtls, &cfg, &tr, flight, EMBED_SIZEOF(flight));
    TEST_ASSERT_TRUE(fl > 0);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n >= 0);

    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, (embed_word)fl, &pt);
    TEST_ASSERT_TRUE(dtls_record_n > 0);
    embed_u8 sh[512];
    embed_word sh_len = frag_to_tls(pt.fragment, pt.frag_len, sh);
    TEST_ASSERT_TRUE(sh_len > 0);
    embed_u8 server_pub[32];
    TEST_ASSERT_TRUE(sh_keyshare(sh, sh_len, server_pub));
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    embed_u8 *t;
    t = tw_t;
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, t);
    sha256.take(t, sh, sh_len);
    embed_u8 h[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h, .at = sha256.finish(t), .size = (embed_word)IDEMIP_SHA256_LEN);
    embed_u8 ecdhe[32];
    (void)x25519.shared(tw, CLIENT_X25519_PRIV, server_pub, ecdhe);
    Tls13KeySchedule cks;
    static embed_u8 ks_store_929[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.bind.s = ks_store_929;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13KsV.step.ch_sh_hash = h;
    Tls13Ks.handshake(EMBED_NULL);
    DtlsRecordKeys cli_write;
    DtlsRecord.keys_derive(dtls_record_work, &cli_write, DTLS_CIPHER_AES_128_GCM_SHA256, 2, cks.s + TLS13_KS_CLIENT_HS);

    DtlsRecordNumber rns[5] = {{0, 0}, {2, 0}, {2, 1}, {2, 2}, {2, 3}};
    embed_u8 ack_body[2 + 5 * 16];
    embed_word dtls_handshake_n =
        DtlsHandshake.ack_build(dtls_handshake_work, rns, 5, ack_body, EMBED_SIZEOF(ack_body));
    embed_word bl = dtls_handshake_n;
    TEST_ASSERT_TRUE(bl > 0);
    embed_u8 ack_rec[160];
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &cli_write, 0, PROTOCORE_DTLS_CT_ACK, ack_body, bl, ack_rec,
                                       EMBED_SIZEOF(ack_rec), EMBED_NULL, 0);
    embed_word ar = dtls_record_n;
    TEST_ASSERT_TRUE(ar > 0);

    embed_u8 out[64];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = ack_rec;
    DtlsServerV.process_args.len = ar;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
}

static embed_word plain_hs_record(embed_u8 *out, embed_word out_cap, const embed_u8 *tls_msg, embed_word tls_len,
                                  embed_u16 msg_seq, embed_u64 rec_seq)
{
    embed_u8 frag[512];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, tls_msg[0], msg_seq, (embed_u32)(tls_len - 4), 0, tls_msg + 4,
                                 (embed_u32)(tls_len - 4), frag, EMBED_SIZEOF(frag));
    embed_word fl = dtls_handshake_n;
    if (!fl)
    {
        return 0;
    }
    embed_word dtls_record_n =
        DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, rec_seq, frag, fl, out, out_cap);
    return dtls_record_n;
}

typedef struct
{
    Tls13KeySchedule cks;
    DtlsRecordKeys cli_hs_write;
    DtlsRecordKeys srv_hs_read;
    DtlsRecordKeys cli_app_write;
    DtlsRecordKeys cli_app_read;
    embed_u8 cfin_frag[80];
    embed_word cfin_frag_len;
} ClientSession;

static embed_bool run_to_finished(DtlsConn *conn, DtlsServerConfig *cfg, ClientSession *st)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    DtlsServerV.init_args.c = conn;
    DtlsServerV.init_args.cfg = cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    // The ClientHello, and the flight that the server gives for it
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    embed_u8 *tr;
    tr = tw_tr;
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tr);

    embed_u8 rec[320];
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 1, 1);
    if (!rl)
    {
        return EMBED_FALSE;
    }
    embed_u8 flight[2048];
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fl = DtlsServerV.n;
    if (fl <= 0)
    {
        return EMBED_FALSE;
    }

    // The ServerHello is in the clear
    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, (embed_word)fl, &pt);
    embed_word off = dtls_record_n;
    if (!off)
    {
        return EMBED_FALSE;
    }
    embed_u8 sh[512];
    embed_word sh_len = frag_to_tls(pt.fragment, pt.frag_len, sh);
    if (!sh_len)
    {
        return EMBED_FALSE;
    }
    sha256.take(tr, sh, sh_len);
    embed_u8 server_pub[32];
    if (!sh_keyshare(sh, sh_len, server_pub))
    {
        return EMBED_FALSE;
    }

    // The handshake keys come from the shared secret and the transcript
    embed_u8 ecdhe[32];
    (void)x25519.shared(tw, CLIENT_X25519_PRIV, server_pub, ecdhe);
    embed_u8 h[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    static embed_u8 ks_store_1033[PROTOCORE_TLS13_KS_BORROW];
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.ks = &st->cks;
    Tls13KsV.bind.s = ks_store_1033;
    Tls13Ks.early(EMBED_NULL);
    Tls13KsV.bind.ks = &st->cks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13KsV.step.ch_sh_hash = h;
    Tls13Ks.handshake(EMBED_NULL);
    DtlsRecord.keys_derive(dtls_record_work, &st->srv_hs_read, DTLS_CIPHER_AES_128_GCM_SHA256, 2,
                           st->cks.s + TLS13_KS_SERVER_HS);
    DtlsRecord.keys_derive(dtls_record_work, &st->cli_hs_write, DTLS_CIPHER_AES_128_GCM_SHA256, 2,
                           st->cks.s + TLS13_KS_CLIENT_HS);

    // Each protected message of the flight goes into the transcript
    embed_u64 exp_seq = 0;
    while (off < (embed_word)fl)
    {
        embed_word crl = ct_record_len(flight + off, (embed_word)fl - off, 0);
        if (!crl)
        {
            return EMBED_FALSE;
        }
        embed_u8 inner[512];
        DtlsCiphertext info;
        embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &st->srv_hs_read, exp_seq, flight + off, crl,
                                                         inner, EMBED_SIZEOF(inner), &info, EMBED_NULL, 0);
        if (!dtls_record_ok)
        {
            return EMBED_FALSE;
        }
        exp_seq = info.seq + 1;
        off += crl;
        embed_u8 msg[512];
        embed_word mlen = frag_to_tls(inner, info.pt_len, msg);
        if (!mlen)
        {
            return EMBED_FALSE;
        }
        sha256.take(tr, msg, mlen);
    }

    // The application secrets, from the transcript up to the Finished of the server
    embed_u8 h_sfin[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h_sfin, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &st->cks;
    Tls13KsV.step.ch_sfin_hash = h_sfin;
    Tls13Ks.master(EMBED_NULL);
    DtlsRecord.keys_derive(dtls_record_work, &st->cli_app_write, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           st->cks.s + TLS13_KS_CLIENT_AP);
    DtlsRecord.keys_derive(dtls_record_work, &st->cli_app_read, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           st->cks.s + TLS13_KS_SERVER_AP);

    // The Finished of the client, which the caller sends
    embed_u8 verify[32];
    Tls13KsV.bind.ks = &st->cks;
    Tls13KsV.finished_args.base_secret = st->cks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = h_sfin;
    Tls13KsV.finished_args.out = verify;
    Tls13Ks.finished_mac(EMBED_NULL);
    embed_u8 cfin[64];
    Tls13MsgV.build_finished_args.out = cfin;
    Tls13MsgV.build_finished_args.cap = EMBED_SIZEOF(cfin);
    Tls13MsgV.build_finished_args.verify_data = verify;
    Tls13MsgV.build_finished_args.verify_len = 32;
    Tls13Msg.build_finished(tls13_msg_work);
    embed_word cfin_len = Tls13MsgV.n;
    if (cfin_len < 4)
    {
        return EMBED_FALSE;
    }
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, cfin[0], 2, (embed_u32)(cfin_len - 4), 0, cfin + 4,
                                 (embed_u32)(cfin_len - 4), st->cfin_frag, EMBED_SIZEOF(st->cfin_frag));
    st->cfin_frag_len = dtls_handshake_n;
    return st->cfin_frag_len > 0;
}

static int feed_client_finished(DtlsConn *conn, ClientSession *st, embed_u64 seq, embed_u8 *out, embed_word out_cap)
{
    embed_u8 rec[128];
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &st->cli_hs_write, seq, PROTOCORE_DTLS_CT_HANDSHAKE, st->cfin_frag,
                           st->cfin_frag_len, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    embed_word rl = dtls_record_n;
    if (!rl)
    {
        return -2;
    }
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = out_cap;
    DtlsServer.process(dtls_server_work);
    return DtlsServerV.n;
}

static int feed_epoch2_msg(DtlsConn *conn, ClientSession *st, embed_u64 seq, embed_u16 msg_seq, const embed_u8 *tls_msg,
                           embed_word tls_len, embed_u8 *out, embed_word out_cap)
{
    embed_u8 frag[128];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, tls_msg[0], msg_seq, (embed_u32)(tls_len - 4), 0, tls_msg + 4,
                                 (embed_u32)(tls_len - 4), frag, EMBED_SIZEOF(frag));
    embed_word fl = dtls_handshake_n;
    if (!fl)
    {
        return -2;
    }
    embed_u8 rec[192];
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &st->cli_hs_write, seq, PROTOCORE_DTLS_CT_HANDSHAKE,
                                                  frag, fl, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    embed_word rl = dtls_record_n;
    if (!rl)
    {
        return -2;
    }
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = out_cap;
    DtlsServer.process(dtls_server_work);
    return DtlsServerV.n;
}

static int feed_epoch2_ack(DtlsConn *conn, ClientSession *st, embed_u64 seq, const embed_u8 *body, embed_word blen,
                           embed_u8 *out, embed_word out_cap)
{
    embed_u8 rec[192];
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &st->cli_hs_write, seq, PROTOCORE_DTLS_CT_ACK, body,
                                                  blen, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    embed_word rl = dtls_record_n;
    if (!rl)
    {
        return -2;
    }
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = out_cap;
    DtlsServer.process(dtls_server_work);
    return DtlsServerV.n;
}

void test_ciphertext_truncated_header_stops_walk(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 out[64];

    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    const embed_u8 short_len[3] = {0x2C, 0x00, 0x01};
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = short_len;
    DtlsServerV.process_args.len = EMBED_SIZEOF(short_len);
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);

    DtlsServerV.init_args.c = &g_dtls2;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    const embed_u8 long_len[5] = {0x2C, 0x00, 0x01, 0x00, 0xFF};
    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = long_len;
    DtlsServerV.process_args.len = EMBED_SIZEOF(long_len);
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
}

void test_ciphertext_before_keys_is_discarded(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 out[64];

    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    const embed_u8 with_len[7] = {0x2C, 0x00, 0x01, 0x00, 0x02, 0xAA, 0xBB};
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = with_len;
    DtlsServerV.process_args.len = EMBED_SIZEOF(with_len);
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);

    DtlsServerV.init_args.c = &g_dtls2;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    const embed_u8 no_len[4] = {0x20, 0x01, 0xAA, 0xBB};
    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = no_len;
    DtlsServerV.process_args.len = EMBED_SIZEOF(no_len);
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
}

void test_plaintext_non_handshake_record_ignored(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    const embed_u8 alert_body[2] = {0x01, 0x00};
    embed_u8 rec[32];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_ALERT, 0, 0, alert_body,
                                                          EMBED_SIZEOF(alert_body), rec, EMBED_SIZEOF(rec));
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 out[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tw_t);
    embed_u8 ch_rec[320];
    embed_word ch_rl = plain_hs_record(ch_rec, EMBED_SIZEOF(ch_rec), ch, ch_len, 1, 1);
    TEST_ASSERT_TRUE(ch_rl > 0);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = ch_rec;
    DtlsServerV.process_args.len = ch_rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
}

void test_truncated_handshake_fragment_ignored(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    const embed_u8 stub[5] = {0x01, 0x00, 0x00, 0x20, 0x00};
    embed_u8 rec[32];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, stub,
                                                          EMBED_SIZEOF(stub), rec, EMBED_SIZEOF(rec));
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 out[64];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
}

void test_fragment_for_other_msg_seq_ignored(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tw_t);
    embed_u8 rec[320];
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 7, 0);
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 out[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);

    embed_word rl0 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 1, 1);
    TEST_ASSERT_TRUE(rl0 > 0);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl0;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
}

void test_oversize_handshake_message_rejected(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    const embed_u8 body[8] = {0};
    embed_u8 frag[32];
    embed_word dtls_handshake_n = DtlsHandshake.frag_build(dtls_handshake_work, TLS_HS_CLIENT_HELLO, 0,
                                                           (embed_u32)(PROTOCORE_DTLS_CONN_REASM_CAP + 1), 0, body,
                                                           EMBED_SIZEOF(body), frag, EMBED_SIZEOF(frag));
    embed_word fl = dtls_handshake_n;
    TEST_ASSERT_TRUE(fl > 0);
    embed_u8 rec[64];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, frag, fl,
                                                          rec, EMBED_SIZEOF(rec));
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 out[64];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(50, DtlsServerV.value);
}

void test_unexpected_message_in_start_rejected(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    embed_u8 fin[36];
    fin[0] = TLS_HS_FINISHED;
    fin[1] = 0;
    fin[2] = 0;
    fin[3] = 32;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (fin + 4), .val = (embed_u8)(0xAA), .bytes = (32));
    embed_u8 rec[64];
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), fin, EMBED_SIZEOF(fin), 0, 0);
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 out[64];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(10, DtlsServerV.value);
}

void test_client_hello_missing_algorithms_rejected(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 rec[320];
    embed_u8 out[2048];

    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 ch_a[256];
    embed_word la = build_client_hello_ex(ch_a, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                          TLS_GROUP_X25519, 0x0804);
    embed_word ra = plain_hs_record(rec, EMBED_SIZEOF(rec), ch_a, la, 0, 0);
    TEST_ASSERT_TRUE(ra > 0);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = ra;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(40, DtlsServerV.value);

    DtlsServerV.init_args.c = &g_dtls2;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 ch_b[256];
    embed_word lb = build_client_hello_ex(ch_b, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                          0x0017, TLS_SIG_ED25519);
    embed_word rb = plain_hs_record(rec, EMBED_SIZEOF(rec), ch_b, lb, 0, 0);
    TEST_ASSERT_TRUE(rb > 0);
    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rb;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(40, DtlsServerV.value);
}

void test_oversize_certificate_is_internal_error(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    static embed_u8 big_cert[PROTOCORE_DTLS_CONN_MSG_CAP + 200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big_cert), .val = (embed_u8)(0xAB), .bytes = (EMBED_SIZEOF(big_cert)));

    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    cfg.cert_der = big_cert;
    cfg.cert_len = EMBED_SIZEOF(big_cert);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tw_t);
    embed_u8 rec[320];
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 1, 1);
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 out[4096];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(80, DtlsServerV.value);
}

void test_flight_out_cap_too_small_is_internal_error(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 rec[320];
    embed_u8 tiny[64];

    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tw_t);
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 1, 1);
    TEST_ASSERT_TRUE(rl > 0);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = tiny;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(tiny);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(80, DtlsServerV.value);

    DtlsServerV.init_args.c = &g_dtls2;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = TEST_PEER_ADDR;
    DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(TEST_PEER_ADDR);
    DtlsServer.init(dtls_server_work);
    embed_u8 ch1[256];
    embed_word ch1_len = build_client_hello_ex(ch1, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                               TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_word r1 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch1, ch1_len, 0, 0);
    TEST_ASSERT_TRUE(r1 > 0);
    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r1;
    DtlsServerV.process_args.out = tiny;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(tiny);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(80, DtlsServerV.value);
}

void test_retransmit_out_cap_too_small(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 *tr;
    embed_u8 flight[2048];
    TEST_ASSERT_TRUE(drive_server_flight(&g_dtls, &cfg, &tr, flight, EMBED_SIZEOF(flight)) > 0);

    advance_ms(PROTOCORE_DTLS_PTO_INITIAL_MS);
    embed_u8 tiny[32];
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = tiny;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(tiny);
    DtlsServer.on_timeout(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
}

void test_timer_idle_when_done_or_failed(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 out[256];

    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
    advance_ms(PROTOCORE_DTLS_PTO_MAX_MS);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = out;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.on_timeout(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);

    embed_u8 *tr;
    embed_u8 flight[2048];
    TEST_ASSERT_TRUE(drive_server_flight(&g_dtls2, &cfg, &tr, flight, EMBED_SIZEOF(flight)) > 0);
    DtlsServerV.timeout_ms_args.c = &g_dtls2;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n >= 0);
    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    embed_u8 rec[320];
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 1, 1);
    TEST_ASSERT_TRUE(rl > 0);
    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n); // An unprotected record does not end a handshake.
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_WAIT_FINISHED, g_dtls2.state);
    g_dtls2.state = DTLS_CONN_STATE_FAILED;
    DtlsServerV.timeout_ms_args.c = &g_dtls2;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.on_timeout_args.c = &g_dtls2;
    DtlsServerV.on_timeout_args.out = out;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.on_timeout(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
}

void test_client_finished_error_paths(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 out[256];

    ClientSession sa;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &sa));
    embed_u8 shortfin[35];
    shortfin[0] = TLS_HS_FINISHED;
    shortfin[1] = 0;
    shortfin[2] = 0;
    shortfin[3] = 31;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (shortfin + 4), .val = (embed_u8)(0x5A), .bytes = (31));
    TEST_ASSERT_EQUAL_INT(
        -1, feed_epoch2_msg(&g_dtls, &sa, 0, 2, shortfin, EMBED_SIZEOF(shortfin), out, EMBED_SIZEOF(out)));
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(50, DtlsServerV.value);

    ClientSession sb;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls2, &cfg, &sb));
    embed_u8 badfin[36];
    badfin[0] = TLS_HS_FINISHED;
    badfin[1] = 0;
    badfin[2] = 0;
    badfin[3] = 32;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (badfin + 4), .val = (embed_u8)(0xAA), .bytes = (32));
    TEST_ASSERT_EQUAL_INT(-1,
                          feed_epoch2_msg(&g_dtls2, &sb, 0, 2, badfin, EMBED_SIZEOF(badfin), out, EMBED_SIZEOF(out)));
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(51, DtlsServerV.value);

    ClientSession sc;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls2, &cfg, &sc));
    embed_u8 stray[14];
    stray[0] = TLS_HS_CLIENT_HELLO;
    stray[1] = 0;
    stray[2] = 0;
    stray[3] = 10;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (stray + 4), .val = (embed_u8)(0x11), .bytes = (10));
    TEST_ASSERT_EQUAL_INT(-1, feed_epoch2_msg(&g_dtls2, &sc, 0, 2, stray, EMBED_SIZEOF(stray), out, EMBED_SIZEOF(out)));
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(10, DtlsServerV.value);
}

void test_ack_malformed_and_partial_keep_timer(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_DTLS_PTO_INITIAL_MS, DtlsServerV.n);
    embed_u8 out[2048];

    const embed_u8 malformed[2] = {0x00, 0x10};
    TEST_ASSERT_EQUAL_INT(0,
                          feed_epoch2_ack(&g_dtls, &st, 0, malformed, EMBED_SIZEOF(malformed), out, EMBED_SIZEOF(out)));
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_DTLS_PTO_INITIAL_MS, DtlsServerV.n);

    // Sec 7.2: the record of the ServerHello. The open part of the flight goes out again at once, on a longer timer.
    DtlsRecordNumber one = {0, 1};
    embed_u8 body[2 + 16];
    embed_word dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, &one, 1, body, EMBED_SIZEOF(body));
    embed_word bl = dtls_handshake_n;
    TEST_ASSERT_TRUE(bl > 0);
    TEST_ASSERT_TRUE(feed_epoch2_ack(&g_dtls, &st, 1, body, bl, out, EMBED_SIZEOF(out)) > 0);
    TEST_ASSERT_EQUAL_HEX8(0x20u, out[0] & 0xE0u); // no ServerHello is in the clear in front of it
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_DTLS_PTO_INITIAL_MS * 2, DtlsServerV.n);
    // The same ACK again tells no news. An ACK with no numbers asks for the open part (sec 7.1).
    TEST_ASSERT_EQUAL_INT(0, feed_epoch2_ack(&g_dtls, &st, 2, body, bl, out, EMBED_SIZEOF(out)));
    static const embed_u8 EMPTY[2] = {0u, 0u};
    TEST_ASSERT_TRUE(feed_epoch2_ack(&g_dtls, &st, 3, EMPTY, EMBED_SIZEOF(EMPTY), out, EMBED_SIZEOF(out)) > 0);
}

void test_ack_replay_and_late_ack_ignored(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    embed_u8 out[256];

    DtlsRecordNumber rns[5] = {{0, 1}, {2, 0}, {2, 1}, {2, 2}, {2, 3}};
    embed_u8 body[2 + 5 * 16];
    embed_word dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, rns, 5, body, EMBED_SIZEOF(body));
    embed_word bl = dtls_handshake_n;
    TEST_ASSERT_TRUE(bl > 0);
    embed_u8 rec[192];
    embed_word dtls_record_n = DtlsRecord.protect(dtls_record_work, &st.cli_hs_write, 0, PROTOCORE_DTLS_CT_ACK, body,
                                                  bl, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);

    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);

    TEST_ASSERT_EQUAL_INT(0, feed_epoch2_ack(&g_dtls, &st, 1, body, bl, out, EMBED_SIZEOF(out)));
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);

    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 2, out, EMBED_SIZEOF(out)) > 0);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
}

void test_completion_ack_deferred_when_out_full(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));

    embed_u8 tiny[16];
    TEST_ASSERT_EQUAL_INT(0, feed_client_finished(&g_dtls, &st, 0, tiny, EMBED_SIZEOF(tiny)));
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);

    embed_u8 out[128];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = tiny;
    DtlsServerV.process_args.len = 0;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    int n = DtlsServerV.n;
    TEST_ASSERT_TRUE(n > 0);
    embed_u8 pt[64];
    DtlsCiphertext info;
    embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &st.cli_app_read, 0, out, (embed_word)n, pt,
                                                     EMBED_SIZEOF(pt), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ACK, info.content_type);
}

void test_forged_record_does_not_end_the_association(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);

    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    embed_u8 out[512];
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);

    embed_u8 junk[48];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (junk), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(junk)));
    junk[0] = 0x2F;
    junk[3] = 0x00;
    junk[4] = 0x2B;
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = junk;
    DtlsServerV.process_args.len = EMBED_SIZEOF(junk);
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);

    const embed_u8 payload[5] = {'h', 'e', 'l', 'l', 'o'};
    embed_u8 apprec[64];
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &st.cli_app_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, payload,
                           EMBED_SIZEOF(payload), apprec, EMBED_SIZEOF(apprec), EMBED_NULL, 0);
    embed_word pl = dtls_record_n;
    TEST_ASSERT_TRUE(pl > 0);
    embed_u8 plain[64];
    embed_word plen = 0;
    DtlsServerV.open_app_args.c = &g_dtls;
    DtlsServerV.open_app_args.rec = apprec;
    DtlsServerV.open_app_args.rec_len = pl;
    DtlsServerV.open_app_args.out = plain;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServerV.open_app_args.out_len = &plen;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(payload), (embed_u32)plen);
    TEST_ASSERT_EQUAL_MEMORY(payload, plain, EMBED_SIZEOF(payload));
}

void test_app_records_before_and_after_established(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    const embed_u8 payload[5] = {'h', 'e', 'l', 'l', 'o'};
    embed_u8 plain[64];
    embed_word plen = 0;

    // Before the handshake, no call gives data, keys or a connection ID
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 dummy[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (dummy), .val = (embed_u8)(0x2F), .bytes = (EMBED_SIZEOF(dummy)));
    DtlsServerV.open_app_args.c = &g_dtls;
    DtlsServerV.open_app_args.rec = dummy;
    DtlsServerV.open_app_args.rec_len = EMBED_SIZEOF(dummy);
    DtlsServerV.open_app_args.out = plain;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServerV.open_app_args.out_len = &plen;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);
    DtlsServerV.seal_app_args.c = &g_dtls;
    DtlsServerV.seal_app_args.data = payload;
    DtlsServerV.seal_app_args.len = EMBED_SIZEOF(payload);
    DtlsServerV.seal_app_args.out = plain;
    DtlsServerV.seal_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServer.seal_app(dtls_server_work);
    embed_word sealed = DtlsServerV.n;
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)sealed);
    DtlsServerV.app_write_keys_args.c = &g_dtls;
    DtlsServer.app_write_keys(dtls_server_work);
    TEST_ASSERT_NULL(DtlsServerV.ptr);
    DtlsServerV.app_read_keys_args.c = &g_dtls;
    DtlsServer.app_read_keys(dtls_server_work);
    TEST_ASSERT_NULL(DtlsServerV.ptr);
    embed_u8 cid_out[PROTOCORE_DTLS_CID_MAX];
    DtlsServerV.local_cid_args.c = &g_dtls;
    DtlsServerV.local_cid_args.out = cid_out;
    DtlsServer.local_cid(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)DtlsServerV.n);

    // After the handshake, the keys are there
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls2, &cfg, &st));
    embed_u8 out[256];
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls2, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    DtlsServerV.established_args.c = &g_dtls2;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
    DtlsServerV.app_write_keys_args.c = &g_dtls2;
    DtlsServer.app_write_keys(dtls_server_work);
    TEST_ASSERT_NOT_NULL(DtlsServerV.ptr);

    // A record that no key protects does not open
    embed_u8 junk[48];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (junk), .val = (embed_u8)(0xA5), .bytes = (EMBED_SIZEOF(junk)));
    junk[0] = 0x2F;
    junk[3] = 0x00;
    junk[4] = 0x2B;
    DtlsServerV.open_app_args.c = &g_dtls2;
    DtlsServerV.open_app_args.rec = junk;
    DtlsServerV.open_app_args.rec_len = EMBED_SIZEOF(junk);
    DtlsServerV.open_app_args.out = plain;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServerV.open_app_args.out_len = &plen;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);

    // An ACK opens, and it is no application data
    embed_u8 ackrec[64];
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &st.cli_app_write, 0, PROTOCORE_DTLS_CT_ACK, payload,
                           EMBED_SIZEOF(payload), ackrec, EMBED_SIZEOF(ackrec), EMBED_NULL, 0);
    embed_word al = dtls_record_n;
    TEST_ASSERT_TRUE(al > 0);
    DtlsServerV.open_app_args.c = &g_dtls2;
    DtlsServerV.open_app_args.rec = ackrec;
    DtlsServerV.open_app_args.rec_len = al;
    DtlsServerV.open_app_args.out = plain;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServerV.open_app_args.out_len = &plen;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);

    // Application data opens one time, and its copy does not
    embed_u8 apprec[64];
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &st.cli_app_write, 1, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                       payload, EMBED_SIZEOF(payload), apprec, EMBED_SIZEOF(apprec), EMBED_NULL, 0);
    embed_word pl = dtls_record_n;
    TEST_ASSERT_TRUE(pl > 0);
    DtlsServerV.open_app_args.c = &g_dtls2;
    DtlsServerV.open_app_args.rec = apprec;
    DtlsServerV.open_app_args.rec_len = pl;
    DtlsServerV.open_app_args.out = plain;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServerV.open_app_args.out_len = &plen;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(payload), (embed_u32)plen);
    TEST_ASSERT_EQUAL_MEMORY(payload, plain, EMBED_SIZEOF(payload));
    DtlsServerV.open_app_args.c = &g_dtls2;
    DtlsServerV.open_app_args.rec = apprec;
    DtlsServerV.open_app_args.rec_len = pl;
    DtlsServerV.open_app_args.out = plain;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServerV.open_app_args.out_len = &plen;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);

    // A record of the server opens at the client
    embed_u8 srec[64];
    DtlsServerV.seal_app_args.c = &g_dtls2;
    DtlsServerV.seal_app_args.data = payload;
    DtlsServerV.seal_app_args.len = EMBED_SIZEOF(payload);
    DtlsServerV.seal_app_args.out = srec;
    DtlsServerV.seal_app_args.out_cap = EMBED_SIZEOF(srec);
    DtlsServer.seal_app(dtls_server_work);
    embed_word sl = DtlsServerV.n;
    TEST_ASSERT_TRUE(sl > 0);
    DtlsCiphertext info;
    embed_bool dtls_record_ok = DtlsRecord.unprotect(dtls_record_work, &st.cli_app_read, 1, srec, sl, plain,
                                                     EMBED_SIZEOF(plain), &info, EMBED_NULL, 0);
    TEST_ASSERT_TRUE(dtls_record_ok);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_APPLICATION_DATA, info.content_type);
    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(payload), (embed_u32)info.pt_len);
    TEST_ASSERT_EQUAL_MEMORY(payload, plain, EMBED_SIZEOF(payload));
}

void test_conn_id_edge_cases(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    embed_u8 rec[320];
    embed_u8 flight[2048];
    embed_u8 cid_out[PROTOCORE_DTLS_CID_MAX];

    embed_u8 big_cid[PROTOCORE_DTLS_CID_MAX + 1];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big_cid), .val = (embed_u8)(0xD1), .bytes = (EMBED_SIZEOF(big_cid)));
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 ch_a[256];
    embed_word la = build_client_hello_ex(ch_a, client_pub, EMBED_TRUE, EMBED_NULL, 0, big_cid, EMBED_SIZEOF(big_cid),
                                          EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    la = dtls_second_hello(SERVER_COOKIE_KEY, ch_a, la, EMBED_NULL, 0, tw_t);
    embed_word ra = plain_hs_record(rec, EMBED_SIZEOF(rec), ch_a, la, 1, 1);
    TEST_ASSERT_TRUE(ra > 0);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = ra;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fa = DtlsServerV.n;
    TEST_ASSERT_TRUE(fa > 0);
    DtlsServerV.local_cid_args.c = &g_dtls;
    DtlsServerV.local_cid_args.out = cid_out;
    DtlsServer.local_cid(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)DtlsServerV.n);
    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, (embed_word)fa, &pt);
    embed_word shl = dtls_record_n;
    TEST_ASSERT_TRUE(shl > 0);
    TEST_ASSERT_TRUE((flight[shl] & 0x10) == 0);

    const embed_u8 empty_cid[1] = {0};
    DtlsServerV.init_args.c = &g_dtls2;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 ch_b[256];
    embed_word lb = build_client_hello_ex(ch_b, client_pub, EMBED_TRUE, EMBED_NULL, 0, empty_cid, 0, EMBED_FALSE,
                                          TLS_GROUP_X25519, TLS_SIG_ED25519);
    lb = dtls_second_hello(SERVER_COOKIE_KEY, ch_b, lb, EMBED_NULL, 0, tw_t);
    embed_word rb = plain_hs_record(rec, EMBED_SIZEOF(rec), ch_b, lb, 1, 1);
    TEST_ASSERT_TRUE(rb > 0);
    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rb;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    int fb = DtlsServerV.n;
    TEST_ASSERT_TRUE(fb > 0);
    DtlsServerV.local_cid_args.c = &g_dtls2;
    DtlsServerV.local_cid_args.out = cid_out;
    DtlsServer.local_cid(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_DTLS_CONN_LOCAL_CID_LEN, (embed_u32)DtlsServerV.n);
    TEST_ASSERT_EQUAL_MEMORY(SERVER_RANDOM, cid_out, PROTOCORE_DTLS_CONN_LOCAL_CID_LEN);
    dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, flight, (embed_word)fb, &pt);
    embed_word shl_b = dtls_record_n;
    TEST_ASSERT_TRUE(shl_b > 0);
    TEST_ASSERT_TRUE((flight[shl_b] & 0x10) == 0);
}

static embed_bool hrr_roundtrip_accepted(const embed_u8 *addr, embed_word addr_len)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = addr;
    DtlsServerV.init_args.peer_addr_len = addr_len;
    DtlsServer.init(dtls_server_work);

    embed_u8 ch1[256];
    embed_word ch1_len = build_client_hello_ex(ch1, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                               TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 rec[420];
    embed_word r1 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch1, ch1_len, 0, 0);
    if (!r1)
    {
        return EMBED_FALSE;
    }
    embed_u8 hrr_flight[512];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r1;
    DtlsServerV.process_args.out = hrr_flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(hrr_flight);
    DtlsServer.process(dtls_server_work);
    int hf = DtlsServerV.n;
    if (hf <= 0)
    {
        return EMBED_FALSE;
    }

    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, hrr_flight, (embed_word)hf, &pt);
    if (!dtls_record_n)
    {
        return EMBED_FALSE;
    }
    embed_u8 hrr[512];
    embed_word hrr_len = frag_to_tls(pt.fragment, pt.frag_len, hrr);
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_word cookie_len = 0;
    if (!hrr_len || !hrr_cookie(hrr, hrr_len, cookie, &cookie_len))
    {
        return EMBED_FALSE;
    }

    embed_u8 ch2[320];
    embed_word ch2_len = build_client_hello_ex(ch2, client_pub, EMBED_TRUE, cookie, cookie_len, EMBED_NULL, 0,
                                               EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_word r2 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch2, ch2_len, 1, 1);
    if (!r2)
    {
        return EMBED_FALSE;
    }
    embed_u8 flight[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r2;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    return DtlsServerV.n > 0;
}

void test_flight_fragments_to_the_pmtu(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    cfg.pmtu = 96;

    embed_u8 *tr;
    embed_u8 flight[2048];
    int fl = drive_server_flight(&g_dtls, &cfg, &tr, flight, EMBED_SIZEOF(flight));
    TEST_ASSERT_TRUE(fl > 0);

    TEST_ASSERT_TRUE(g_dtls.flight_count > 5);

    for (embed_u8 i = 0; i < g_dtls.flight_count; i++)
    {
        TEST_ASSERT_TRUE(g_dtls.flight_parts[i].len + PROTOCORE_DTLS_HS_HDR_LEN + PROTOCORE_DTLS_REC_OVERHEAD_MAX <=
                         cfg.pmtu);
    }

    DtlsServerConfig wide;
    server_cfg(&wide, server_ed_pub);
    embed_u8 *tr2;
    embed_u8 flight2[2048];
    TEST_ASSERT_TRUE(drive_server_flight(&g_dtls2, &wide, &tr2, flight2, EMBED_SIZEOF(flight2)) > 0);
    TEST_ASSERT_TRUE(g_dtls2.flight_count < g_dtls.flight_count);
}

void test_cookie_is_worthless_to_another_peer(void)
{
    static const embed_u8 OTHER_ADDR[] = {10, 0, 0, 9, 0x30, 0x39};

    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);

    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = TEST_PEER_ADDR;
    DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(TEST_PEER_ADDR);
    DtlsServer.init(dtls_server_work);
    embed_u8 ch1[256];
    embed_word ch1_len = build_client_hello_ex(ch1, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                               TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 rec[420];
    embed_word r1 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch1, ch1_len, 0, 0);
    TEST_ASSERT_TRUE(r1 > 0);
    embed_u8 hrr_flight[512];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r1;
    DtlsServerV.process_args.out = hrr_flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(hrr_flight);
    DtlsServer.process(dtls_server_work);
    int hf = DtlsServerV.n;
    TEST_ASSERT_TRUE(hf > 0);

    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, hrr_flight, (embed_word)hf, &pt);
    TEST_ASSERT_TRUE(dtls_record_n > 0);
    embed_u8 hrr[512];
    embed_word hrr_len = frag_to_tls(pt.fragment, pt.frag_len, hrr);
    TEST_ASSERT_TRUE(hrr_len > 0);
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_word cookie_len = 0;
    TEST_ASSERT_TRUE(hrr_cookie(hrr, hrr_len, cookie, &cookie_len));

    embed_u8 ch2[320];
    embed_word ch2_len = build_client_hello_ex(ch2, client_pub, EMBED_TRUE, cookie, cookie_len, EMBED_NULL, 0,
                                               EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_word r2 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch2, ch2_len, 1, 1);
    TEST_ASSERT_TRUE(r2 > 0);

    embed_u8 rec1[420];
    embed_word r1b = plain_hs_record(rec1, EMBED_SIZEOF(rec1), ch1, ch1_len, 0, 0);
    TEST_ASSERT_TRUE(r1b > 0);
    DtlsServerV.init_args.c = &g_dtls2;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = OTHER_ADDR;
    DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(OTHER_ADDR);
    DtlsServer.init(dtls_server_work);
    embed_u8 flight[2048];
    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = rec1;
    DtlsServerV.process_args.len = r1b;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);

    DtlsServerV.process_args.c = &g_dtls2;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r2;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(47, DtlsServerV.value);

    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r2;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
}

void test_peer_addr_zero_length_and_clamped(void)
{

    TEST_ASSERT_TRUE(hrr_roundtrip_accepted(TEST_PEER_ADDR, 0));
    embed_u8 big_addr[PROTOCORE_DTLS_PEER_ADDR_MAX + 14];
    for (embed_word i = 0; i < EMBED_SIZEOF(big_addr); i++)
    {
        big_addr[i] = (embed_u8)(0x40 + i);
    }
    TEST_ASSERT_TRUE(hrr_roundtrip_accepted(big_addr, EMBED_SIZEOF(big_addr)));
}

void test_hrr_retry_without_keyshare_rejected(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = TEST_PEER_ADDR;
    DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(TEST_PEER_ADDR);
    DtlsServer.init(dtls_server_work);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello_ex(ch, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                              TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 rec[320];
    embed_word r1 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 0, 0);
    TEST_ASSERT_TRUE(r1 > 0);
    embed_u8 out[1024];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r1;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);

    // The cookie is good, and the share that the HelloRetryRequest asks for is not there.
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, TEST_PEER_ADDR, EMBED_SIZEOF(TEST_PEER_ADDR), tw_t);
    embed_word r2 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 1, 1);
    TEST_ASSERT_TRUE(r2 > 0);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r2;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(40, DtlsServerV.value);
}

void test_hrr_retry_with_corrupt_cookie_rejected(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = TEST_PEER_ADDR;
    DtlsServerV.init_args.peer_addr_len = EMBED_SIZEOF(TEST_PEER_ADDR);
    DtlsServer.init(dtls_server_work);

    embed_u8 ch1[256];
    embed_word ch1_len = build_client_hello_ex(ch1, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_FALSE,
                                               TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 rec[420];
    embed_word r1 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch1, ch1_len, 0, 0);
    TEST_ASSERT_TRUE(r1 > 0);
    embed_u8 hrr_flight[512];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r1;
    DtlsServerV.process_args.out = hrr_flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(hrr_flight);
    DtlsServer.process(dtls_server_work);
    int hf = DtlsServerV.n;
    TEST_ASSERT_TRUE(hf > 0);

    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(dtls_record_work, hrr_flight, (embed_word)hf, &pt);
    TEST_ASSERT_TRUE(dtls_record_n > 0);
    embed_u8 hrr[512];
    embed_word hrr_len = frag_to_tls(pt.fragment, pt.frag_len, hrr);
    TEST_ASSERT_TRUE(hrr_len > 0);
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_word cookie_len = 0;
    TEST_ASSERT_TRUE(hrr_cookie(hrr, hrr_len, cookie, &cookie_len));
    TEST_ASSERT_TRUE(cookie_len > 0);
    cookie[cookie_len - 1] ^= 0xFF;

    embed_u8 ch2[320];
    embed_word ch2_len = build_client_hello_ex(ch2, client_pub, EMBED_TRUE, cookie, cookie_len, EMBED_NULL, 0,
                                               EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_word r2 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch2, ch2_len, 1, 1);
    TEST_ASSERT_TRUE(r2 > 0);
    embed_u8 out[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = r2;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(47, DtlsServerV.value);
}

void test_non_finished_message_after_done_rejected(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    embed_u8 out[256];
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);

    embed_u8 stray[14];
    stray[0] = TLS_HS_CLIENT_HELLO;
    stray[1] = 0;
    stray[2] = 0;
    stray[3] = 10;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (stray + 4), .val = (embed_u8)(0x33), .bytes = (10));
    TEST_ASSERT_EQUAL_INT(-1, feed_epoch2_msg(&g_dtls, &st, 1, 2, stray, EMBED_SIZEOF(stray), out, EMBED_SIZEOF(out)));
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(10, DtlsServerV.value);
}

void test_epoch2_other_content_type_ignored(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));

    const embed_u8 payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    embed_u8 rec[128];
    embed_word dtls_record_n =
        DtlsRecord.protect(dtls_record_work, &st.cli_hs_write, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, payload,
                           EMBED_SIZEOF(payload), rec, EMBED_SIZEOF(rec), EMBED_NULL, 0);
    embed_word rl = dtls_record_n;
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 out[128];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_DTLS_PTO_INITIAL_MS, DtlsServerV.n);

    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 1, out, EMBED_SIZEOF(out)) > 0);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
}

void test_established_requires_app_keys(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    embed_u8 out[512];
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);

    g_dtls.app_ready = EMBED_FALSE;
    DtlsServerV.established_args.c = &g_dtls;
    DtlsServer.established(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);
    DtlsServerV.app_write_keys_args.c = &g_dtls;
    DtlsServer.app_write_keys(dtls_server_work);
    TEST_ASSERT_NULL(DtlsServerV.ptr);
    DtlsServerV.app_read_keys_args.c = &g_dtls;
    DtlsServer.app_read_keys(dtls_server_work);
    TEST_ASSERT_NULL(DtlsServerV.ptr);

    embed_u8 app[64];
    embed_word app_len = 0;
    DtlsServerV.open_app_args.c = &g_dtls;
    DtlsServerV.open_app_args.rec = out;
    DtlsServerV.open_app_args.rec_len = 16;
    DtlsServerV.open_app_args.out = app;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(app);
    DtlsServerV.open_app_args.out_len = &app_len;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_FALSE(DtlsServerV.ok);
}

void test_local_cid_requires_nonempty_id(void)
{
    embed_u8 client_pub[32];
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);

    const embed_u8 peer_cid[2] = {0x77, 0x88};
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    embed_u8 ch[256];
    embed_word chl = build_client_hello_ex(ch, client_pub, EMBED_TRUE, EMBED_NULL, 0, peer_cid, EMBED_SIZEOF(peer_cid),
                                           EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    embed_u8 rec[320];
    chl = dtls_second_hello(SERVER_COOKIE_KEY, ch, chl, EMBED_NULL, 0, tw_t);
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, chl, 1, 1);
    TEST_ASSERT_TRUE(rl > 0);
    embed_u8 flight[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = rl;
    DtlsServerV.process_args.out = flight;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(flight);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    TEST_ASSERT_TRUE(g_dtls.cid_negotiated);

    embed_u8 cid_out[PROTOCORE_DTLS_CID_MAX];
    DtlsServerV.local_cid_args.c = &g_dtls;
    DtlsServerV.local_cid_args.out = cid_out;
    DtlsServer.local_cid(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)PROTOCORE_DTLS_CONN_LOCAL_CID_LEN, (embed_u32)DtlsServerV.n);

    g_dtls.local_cid_len = 0;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (cid_out), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(cid_out)));
    DtlsServerV.local_cid_args.c = &g_dtls;
    DtlsServerV.local_cid_args.out = cid_out;
    DtlsServer.local_cid(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)DtlsServerV.n);
    TEST_ASSERT_EQUAL_UINT8(0xEE, cid_out[0]);
}

static void low_order_share_is_refused(const embed_u8 client_pub[32], const char *what)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);

    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    ch_len = dtls_second_hello(SERVER_COOKIE_KEY, ch, ch_len, EMBED_NULL, 0, tw_t);

    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 1, (embed_u32)(ch_len - 4), 0, ch + 4,
                                 (embed_u32)(ch_len - 4), ch_frag, EMBED_SIZEOF(ch_frag));
    embed_word ch_fl = dtls_handshake_n;
    embed_u8 ch_rec[320];
    embed_word dtls_record_n = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0, ch_frag,
                                                          ch_fl, ch_rec, EMBED_SIZEOF(ch_rec));
    embed_word ch_rl = dtls_record_n;

    embed_u8 out[2048];
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = ch_rec;
    DtlsServerV.process_args.len = ch_rl;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    int rc = DtlsServerV.n;
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, rc, what);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(47, DtlsServerV.value, what);
}

void test_low_order_keyshare_all_zero_is_refused(void)
{
    embed_u8 pub[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pub), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(pub)));
    low_order_share_is_refused(pub, "all-zero key share");
}

void test_low_order_keyshare_one_is_refused(void)
{
    embed_u8 pub[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (pub), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(pub)));
    pub[0] = 0x01;
    low_order_share_is_refused(pub, "key share u=1");
}

// Starts a server with @p cfg, gives it one TLS message in one record, and gives the result of the call.
static int message_to_new_server(DtlsConn *conn, const DtlsServerConfig *cfg, const embed_u8 *message,
                                 embed_word length, embed_u16 msg_seq, embed_u8 *out, embed_word out_cap)
{
    embed_u8 record[400];
    DtlsServerV.init_args.c = conn;
    DtlsServerV.init_args.cfg = cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    const embed_word record_length = plain_hs_record(record, EMBED_SIZEOF(record), message, length, msg_seq, msg_seq);
    TEST_ASSERT_TRUE(record_length > 0);
    DtlsServerV.process_args.c = conn;
    DtlsServerV.process_args.dgram = record;
    DtlsServerV.process_args.len = record_length;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = out_cap;
    DtlsServer.process(dtls_server_work);
    return DtlsServerV.n;
}

static void assert_alert(DtlsConn *conn, embed_u8 alert)
{
    DtlsServerV.alert_args.c = conn;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(alert, DtlsServerV.value);
}

// RFC 9147 sec 4.3: the path sets the size of each fragment. The table of the flight has 16 entries. Thus a small path
// fails at each message of the flight in turn, with internal_error, and a path with the room gives fragments that fit.
void test_each_message_of_a_flight_on_a_small_path(void)
{
    static const embed_u8 CID[2] = {0xD1, 0xD2};
    embed_u8 client_pub[32];
    embed_u8 server_ed_pub[32];
    embed_u8 out[2048];
    embed_u8 hello[256];
    unsigned works = 0u;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    for (unsigned body = 0u; body < 40u; body++)
    {
        for (unsigned with_id = 0u; with_id < 2u; with_id++)
        {
            DtlsServerConfig cfg;
            server_cfg(&cfg, server_ed_pub);
            cfg.pmtu = (embed_u16)(PROTOCORE_DTLS_REC_OVERHEAD_MAX + PROTOCORE_DTLS_HS_HDR_LEN + body);
            embed_word length = build_client_hello_ex(
                hello, client_pub, EMBED_TRUE, EMBED_NULL, 0, with_id != 0u ? CID : EMBED_NULL,
                with_id != 0u ? EMBED_SIZEOF(CID) : 0u, EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
            length = dtls_second_hello(SERVER_COOKIE_KEY, hello, length, EMBED_NULL, 0, tw_t);
            const int result = message_to_new_server(&g_dtls, &cfg, hello, length, 1u, out, EMBED_SIZEOF(out));
            if (result < 0)
            {
                assert_alert(&g_dtls, 80);
                TEST_ASSERT_EQUAL_UINT(0u, works); // when one path has the room, each larger one has it too
                continue;
            }
            works++;
            for (embed_u8 at = 0u; at < g_dtls.flight_count; at++)
            {
                TEST_ASSERT_TRUE(g_dtls.flight_parts[at].len <= body);
            }
        }
    }
    TEST_ASSERT_TRUE(works > 0u);
    // A HelloRetryRequest is a flight too.
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    cfg.pmtu = 1u;
    const embed_word length = build_client_hello_ex(hello, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL, 0,
                                                    EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, length, 0u, out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 80);
}

// A ClientHello that ends early, one with another suite, and one whose certificate types this server does not have.
void test_a_client_hello_that_the_server_cannot_take(void)
{
    embed_u8 client_pub[32];
    embed_u8 server_ed_pub[32];
    embed_u8 out[2048];
    embed_u8 hello[256];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    server_cfg(&cfg, server_ed_pub);

    static const embed_u8 SHORT[] = {TLS_HS_CLIENT_HELLO, 0, 0, 3, 0xFE, 0xFD, 0};
    TEST_ASSERT_EQUAL_INT(-1,
                          message_to_new_server(&g_dtls, &cfg, SHORT, EMBED_SIZEOF(SHORT), 0u, out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 50);

    embed_word length = build_client_hello(hello, client_pub);
    TEST_ASSERT_EQUAL_HEX8(0x13, hello[42]);
    hello[43] = 0x02; // TLS_AES_256_GCM_SHA384 alone
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, length, 0u, out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 40);

    // The list of the certificate types is at the end of this ClientHello: X.509 and RawPublicKey.
    length = build_client_hello_ex(hello, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_TRUE,
                                   TLS_GROUP_X25519, TLS_SIG_ED25519);
    TEST_ASSERT_EQUAL_HEX8(0x00, hello[length - 2u]);
    TEST_ASSERT_EQUAL_HEX8(0x02, hello[length - 1u]);
    hello[length - 2u] = 0x02; // RawPublicKey alone
    length = dtls_second_hello(SERVER_COOKIE_KEY, hello, length, EMBED_NULL, 0, tw_t);
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, length, 1u, out, EMBED_SIZEOF(out)) > 0);
    length = build_client_hello_ex(hello, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_TRUE,
                                   TLS_GROUP_X25519, TLS_SIG_ED25519);
    hello[length - 2u] = 0x01; // OpenPGP alone
    hello[length - 1u] = 0x01;
    length = dtls_second_hello(SERVER_COOKIE_KEY, hello, length, EMBED_NULL, 0, tw_t);
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, length, 1u, out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 43);
}

// RFC 9001 sec 8.2: "A fatal unsupported_extension alert MUST be sent by an implementation that supports this extension
// if the extension is received when the transport is not QUIC."
void test_rfc9001_s8_2_the_parameters_of_quic_end_a_dtls_handshake(void)
{
    // max_idle_timeout (RFC 9000 sec 18.2), with a value of 10
    static const embed_u8 QUIC_PARAMETERS[] = {0x00, 0x39, 0x00, 0x03, 0x01, 0x01, 0x0A};
    const embed_word extensions_at = 46u; // behind the header of 4 octets, and 42 octets of the body
    embed_u8 client_pub[32];
    embed_u8 server_ed_pub[32];
    embed_u8 out[2048];
    embed_u8 hello[256];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    server_cfg(&cfg, server_ed_pub);
    embed_word length = build_client_hello(hello, client_pub);
    TEST_ASSERT_EQUAL_HEX8(length - extensions_at - 2u, hello[extensions_at + 1u]);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hello + length, .src = QUIC_PARAMETERS,
               .bytes = EMBED_SIZEOF(QUIC_PARAMETERS));
    length += EMBED_SIZEOF(QUIC_PARAMETERS);
    // Explicit casts: the hello has less than 256 octets
    hello[extensions_at + 1u] = (embed_u8)(length - extensions_at - 2u);
    hello[3] = (embed_u8)(length - 4u);
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, length, 0u, out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 110);
}

// RFC 9147 sec 4.5.2: the server discards a record that is not whole, and the association stays.
void test_a_plaintext_record_that_ends_early(void)
{
    static const embed_u8 RECORD[] = {PROTOCORE_DTLS_CT_HANDSHAKE, 0xFE, 0xFD, 0, 0};
    embed_u8 server_ed_pub[32];
    embed_u8 out[64];
    DtlsServerConfig cfg;
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    server_cfg(&cfg, server_ed_pub);
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = RECORD;
    DtlsServerV.process_args.len = EMBED_SIZEOF(RECORD);
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    assert_alert(&g_dtls, 0);
}

// RFC 9146 sec 3: with connection ids, each application record has the id that its receiver chose.
void test_application_records_with_a_connection_id(void)
{
    static const embed_u8 PAYLOAD[4] = {'p', 'i', 'n', 'g'};
    static const embed_u8 CLIENT_ID[3] = {0xC1, 0xC2, 0xC3};
    embed_u8 record[96];
    embed_u8 plain[64];
    embed_word length = 0u;
    test_cid_handshake();
    const embed_word sent =
        DtlsRecord.protect(dtls_record_work, &g_dtls.app_read[1].keys, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, PAYLOAD,
                           EMBED_SIZEOF(PAYLOAD), record, EMBED_SIZEOF(record), g_dtls.local_cid, g_dtls.local_cid_len);
    TEST_ASSERT_TRUE(sent > 0u);
    DtlsServerV.open_app_args.c = &g_dtls;
    DtlsServerV.open_app_args.rec = record;
    DtlsServerV.open_app_args.rec_len = sent;
    DtlsServerV.open_app_args.out = plain;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(plain);
    DtlsServerV.open_app_args.out_len = &length;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.ok);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(PAYLOAD), length);
    TEST_ASSERT_EQUAL_MEMORY(PAYLOAD, plain, EMBED_SIZEOF(PAYLOAD));

    DtlsServerV.seal_app_args.c = &g_dtls;
    DtlsServerV.seal_app_args.data = PAYLOAD;
    DtlsServerV.seal_app_args.len = EMBED_SIZEOF(PAYLOAD);
    DtlsServerV.seal_app_args.out = record;
    DtlsServerV.seal_app_args.out_cap = EMBED_SIZEOF(record);
    DtlsServer.seal_app(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    TEST_ASSERT_EQUAL_MEMORY(CLIENT_ID, record + 1, EMBED_SIZEOF(CLIENT_ID));
    DtlsCiphertext info;
    TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &g_dtls.app_write, 1, record, (embed_word)DtlsServerV.n,
                                          plain, EMBED_SIZEOF(plain), &info, CLIENT_ID, EMBED_SIZEOF(CLIENT_ID)));
    TEST_ASSERT_EQUAL_MEMORY(PAYLOAD, plain, EMBED_SIZEOF(PAYLOAD));
}

// ---------------------------------------------------------------------------
// Behind the handshake (RFC 9147 sec 5.8.4, sec 7, sec 8 and sec 9)
// ---------------------------------------------------------------------------

#define HS_REQUEST_CID 9u
#define HS_NEW_CID 10u
#define HS_KEY_UPDATE 24u

// The client side of g_dtls: its keys, its secrets, and its next numbers.
static DtlsRecordKeys g_cw, g_cr;
static embed_u8 g_cw_secret[32], g_cr_secret[32];
static embed_u64 g_cw_seq;
static embed_u16 g_message; // the message_seq of the next message of the client
static embed_u8 g_out[512]; // what the server sent
static embed_word g_out_len;
static embed_word g_data_len; // the application data that came out of the last record
static embed_u8 g_data[256];
static embed_bool g_is_data;

static void client_follows(void)
{
    g_cw = g_dtls.app_read[1].keys;
    g_cr = g_dtls.app_write;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_cw_secret, .src = g_dtls.ks.s + TLS13_KS_CLIENT_AP, .bytes = 32u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_cr_secret, .src = g_dtls.ks.s + TLS13_KS_SERVER_AP, .bytes = 32u);
    g_cw_seq = 0u;
    g_message = (embed_u16)(g_dtls.next_recv_msg_seq + 1u);
}

static void both_up(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, g_out, EMBED_SIZEOF(g_out)) > 0);
    client_follows();
}

// Move a secret and its keys by the rule of RFC 8446 sec 7.2, with HKDF itself and the label prefix of DTLS.
static void side_moves(DtlsRecordKeys *keys, embed_u8 *secret)
{
    static embed_u8 work[IDEMIP_HKDF_WORK_BYTES] __attribute__((aligned(8)));
    embed_u8 next[32];
    const HkdfLabel terms = {.secret = secret, .prefix = "dtls13", .label = "traffic upd"};
    TEST_ASSERT_TRUE(hkdf.expand_label(work, 32u, &terms, next, 32u));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = secret, .src = next, .bytes = 32u);
    DtlsRecord.keys_derive(dtls_record_work, keys, DTLS_CIPHER_AES_128_GCM_SHA256, keys->epoch + 1u, next);
}

// The server opens the record in @p rec, and then writes what it owes into g_out.
static void server_opens(const embed_u8 *rec, embed_word len)
{
    DtlsServerV.open_app_args.c = &g_dtls;
    DtlsServerV.open_app_args.rec = rec;
    DtlsServerV.open_app_args.rec_len = len;
    DtlsServerV.open_app_args.out = g_data;
    DtlsServerV.open_app_args.out_cap = EMBED_SIZEOF(g_data);
    DtlsServerV.open_app_args.out_len = &g_data_len;
    g_data_len = 0u;
    DtlsServer.open_app(dtls_server_work);
    g_is_data = DtlsServerV.ok;
    DtlsServerV.control_args.c = &g_dtls;
    DtlsServerV.control_args.out = g_out;
    DtlsServerV.control_args.out_cap = EMBED_SIZEOF(g_out);
    DtlsServer.control(dtls_server_work);
    g_out_len = (embed_word)DtlsServerV.n;
}

// Send @p len octets as one record of the client under @p keys, with the number @p seq.
static void client_puts(DtlsRecordKeys *keys, embed_u64 seq, embed_u8 type, const embed_u8 *body, embed_word len)
{
    embed_u8 rec[300];
    const embed_word whole = DtlsRecord.protect(dtls_record_work, keys, seq, type, body, len, rec, EMBED_SIZEOF(rec),
                                                g_dtls.cid_negotiated ? g_dtls.local_cid : EMBED_NULL,
                                                g_dtls.cid_negotiated ? g_dtls.local_cid_len : 0u);
    TEST_ASSERT_TRUE(whole > 0u);
    server_opens(rec, whole);
}

// Send the message @p msg_seq of type @p type in one record under the current keys of the client.
static void client_says(embed_u8 type, embed_u16 msg_seq, const embed_u8 *body, embed_u32 len)
{
    embed_u8 message[128];
    const embed_word whole = DtlsHandshake.frag_build(dtls_handshake_work, type, msg_seq, len, 0u, body, len, message,
                                                      EMBED_SIZEOF(message));
    TEST_ASSERT_TRUE(whole > 0u);
    client_puts(&g_cw, g_cw_seq++, PROTOCORE_DTLS_CT_HANDSHAKE, message, whole);
}

// Open the record of the server at @p at. The result is the place behind it, and @p info and @p plain have its content.
static embed_word server_said(embed_word at, DtlsCiphertext *info, embed_u8 *plain)
{
    const embed_word cid_len = g_dtls.cid_negotiated ? g_dtls.peer_cid_len : 0u;
    TEST_ASSERT_TRUE_MESSAGE(at < g_out_len, "the server sent fewer records");
    const embed_word whole = ct_record_len(g_out + at, g_out_len - at, cid_len);
    TEST_ASSERT_TRUE_MESSAGE(DtlsRecord.unprotect(dtls_record_work, &g_cr, 0u, g_out + at, whole, plain, 64u, info,
                                                  cid_len != 0u ? g_dtls.peer_cid : EMBED_NULL, cid_len),
                             "a record of the server did not open");
    return at + whole;
}

// The server sent one record, and it is the fatal alert @p alert (RFC 8446 sec 6.2).
static void server_alert(embed_u8 alert)
{
    embed_u8 plain[64];
    DtlsCiphertext info;
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_said(0u, &info, plain));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, info.content_type);
    TEST_ASSERT_EQUAL_size_t(2u, info.pt_len);
    TEST_ASSERT_EQUAL_UINT8(2u, plain[0]);
    TEST_ASSERT_EQUAL_UINT8(alert, plain[1]);
}

// The record at @p at is an ACK of the record @p seq of epoch @p epoch.
static embed_word server_acks(embed_word at, embed_u64 epoch, embed_u64 seq)
{
    embed_u8 plain[64];
    DtlsCiphertext info;
    DtlsRecordNumber named;
    const embed_word next = server_said(at, &info, plain);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ACK, info.content_type);
    TEST_ASSERT_EQUAL_size_t(18u, info.pt_len); // one number
    TEST_ASSERT_TRUE(DtlsHandshake.ack_at(dtls_handshake_work, plain, info.pt_len, 0u, &named));
    TEST_ASSERT_EQUAL_UINT64(epoch, named.epoch);
    TEST_ASSERT_EQUAL_UINT64(seq, named.seq);
    return next;
}

// The record at @p at has one message. @p seq gets the number of the record.
static embed_word server_message(embed_word at, embed_u8 type, const embed_u8 *body, embed_word len, embed_u64 *seq)
{
    embed_u8 plain[64];
    DtlsCiphertext info;
    DtlsHsHeader head;
    const embed_word next = server_said(at, &info, plain);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_HANDSHAKE, info.content_type);
    TEST_ASSERT_EQUAL_size_t(info.pt_len, DtlsHandshake.header_parse(dtls_handshake_work, plain, info.pt_len, &head));
    TEST_ASSERT_EQUAL_UINT8(type, head.msg_type);
    TEST_ASSERT_EQUAL_UINT32(len, head.length);
    TEST_ASSERT_EQUAL_MEMORY(body, head.fragment, len);
    *seq = info.seq;
    return next;
}

static void client_acks(embed_u64 epoch, embed_u64 seq)
{
    embed_u8 body[32];
    const DtlsRecordNumber named = {.epoch = epoch, .seq = seq};
    const embed_word len = DtlsHandshake.ack_build(dtls_handshake_work, &named, 1u, body, EMBED_SIZEOF(body));
    client_puts(&g_cw, g_cw_seq++, PROTOCORE_DTLS_CT_ACK, body, len);
}

static void data_opens(DtlsRecordKeys *keys, embed_u64 seq)
{
    client_puts(keys, seq, PROTOCORE_DTLS_CT_APPLICATION_DATA, (const embed_u8 *)"data", 4u);
    TEST_ASSERT_TRUE(g_is_data);
    TEST_ASSERT_EQUAL_size_t(4u, g_data_len);
}

// The server seals data, and the client opens it under its keys of the epoch @p epoch.
static void server_data(embed_u64 epoch)
{
    embed_u8 plain[64];
    DtlsCiphertext info;
    DtlsServerV.seal_app_args.c = &g_dtls;
    DtlsServerV.seal_app_args.data = (const embed_u8 *)"back";
    DtlsServerV.seal_app_args.len = 4u;
    DtlsServerV.seal_app_args.out = g_out;
    DtlsServerV.seal_app_args.out_cap = EMBED_SIZEOF(g_out);
    DtlsServer.seal_app(dtls_server_work);
    g_out_len = (embed_word)DtlsServerV.n;
    (void)server_said(0u, &info, plain);
    TEST_ASSERT_EQUAL_UINT64(epoch, g_cr.epoch);
    TEST_ASSERT_EQUAL_MEMORY("back", plain, 4u);
}

static const embed_u8 QUIET[1] = {0u};
static const embed_u8 ASKS[1] = {1u};

// RFC 9147 sec 8: the server ACKs a KeyUpdate and moves its read keys. It keeps the keys of the last epoch, for a
// second copy of the message and for late records. The epoch bits of a record go round after four epochs.
void test_rfc9147_s8_the_server_follows_a_key_update(void)
{
    both_up();
    for (embed_u64 epoch = 3u; epoch < 9u; epoch++)
    {
        const embed_u64 seq = g_cw_seq;
        client_says(HS_KEY_UPDATE, g_message, QUIET, 1u);
        TEST_ASSERT_EQUAL_size_t(g_out_len, server_acks(0u, epoch, seq));
        client_says(HS_KEY_UPDATE, g_message, QUIET, 1u); // The ACK did not arrive.
        TEST_ASSERT_EQUAL_size_t(g_out_len, server_acks(0u, epoch, seq + 1u));
        TEST_ASSERT_EQUAL_UINT64(epoch + 1u, g_dtls.read_epoch);
        g_message++;
        DtlsRecordKeys late = g_cw;
        side_moves(&g_cw, g_cw_secret);
        g_cw_seq = 0u;
        data_opens(&g_cw, g_cw_seq++);
        TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
        data_opens(&late, seq + 5u);
    }
    server_data(3u); // The client asked for nothing.
}

// RFC 9147 sec 8: a request gets a KeyUpdate back. The server sends it again until an ACK comes, and it uses the new
// write keys only after that ACK. An ACK of any copy counts (sec 7.2).
void test_rfc9147_s8_a_request_gets_a_key_update_back(void)
{
    both_up();
    embed_u64 first = 0u;
    embed_u64 copy = 0u;
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    side_moves(&g_cw, g_cw_secret);
    g_cw_seq = 0u;
    embed_word at = server_acks(0u, 3u, 0u);
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(at, HS_KEY_UPDATE, QUIET, 1u, &first));
    server_data(3u);
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u); // The KeyUpdate in flight stays the one message.
    side_moves(&g_cw, g_cw_secret);
    g_cw_seq = 0u;
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_acks(0u, 4u, 0u));

    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    // Sec 5.8.2: the timer is 1.5 times the time of the handshake, which the clock of this test has as 1 ms at most.
    TEST_ASSERT_EQUAL_INT(2, DtlsServerV.n);
    advance_ms(2u);
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = g_out;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(g_out);
    DtlsServer.on_timeout(dtls_server_work);
    g_out_len = (embed_word)DtlsServerV.n;
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(0u, HS_KEY_UPDATE, QUIET, 1u, &copy));
    TEST_ASSERT_GREATER_THAN_UINT64(first, copy);

    client_acks(3u, copy + 7u); // The number of no copy
    client_acks(4u, first);     // The wrong epoch
    server_data(3u);
    client_acks(3u, first);
    side_moves(&g_cr, g_cr_secret);
    // The second request gets its answer now, under the first new key.
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(0u, HS_KEY_UPDATE, QUIET, 1u, &first));
    TEST_ASSERT_EQUAL_UINT64(0u, first);
    client_acks(4u, first);
    side_moves(&g_cr, g_cr_secret);
    TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
    server_data(5u);
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
}

// A client that never sends the ACK does not answer now. The connection ends after the last copy.
void test_a_key_update_with_no_ack_ends_the_connection(void)
{
    both_up();
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    const embed_u32 begin = Clock.ms;
    embed_u32 copies = 0u;
    while (g_dtls.state == DTLS_CONN_STATE_DONE)
    {
        DtlsServerV.timeout_ms_args.c = &g_dtls;
        DtlsServer.timeout_ms(dtls_server_work);
        TEST_ASSERT_TRUE(DtlsServerV.n > 0);
        advance_ms((embed_u32)DtlsServerV.n);
        DtlsServerV.on_timeout_args.c = &g_dtls;
        DtlsServerV.on_timeout_args.out = g_out;
        DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(g_out);
        DtlsServer.on_timeout(dtls_server_work);
        TEST_ASSERT_EQUAL(g_dtls.state == DTLS_CONN_STATE_DONE, DtlsServerV.n > 0);
        copies++;
    }
    // The smallest timer gives a client the same time as the first value of the timer does.
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(PROTOCORE_DTLS_GIVE_UP_MS, Clock.ms - begin);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(PROTOCORE_DTLS_MAX_RETRANSMITS, copies);
    DtlsServer.control(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n); // nobody is there for an alert
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
}

// A message of the client that breaks a rule ends the connection, because its record has protection.
void test_rfc9147_s9_a_malformed_message_ends_the_connection(void)
{
    static const embed_u8 IMMEDIATE[4] = {0u, 1u, 0u, 0u};
    static const struct
    {
        embed_u8 type;
        embed_u8 body[8];
        embed_u32 len;
        embed_bool with_cid;
        embed_u8 alert;
    } BAD[] = {{HS_KEY_UPDATE, {2u}, 1u, EMBED_FALSE, 47u},
               {HS_KEY_UPDATE, {0u, 0u}, 2u, EMBED_FALSE, 50u},
               {HS_KEY_UPDATE, {0u}, 0u, EMBED_FALSE, 50u},
               {TLS_HS_CLIENT_HELLO, {0u}, 1u, EMBED_FALSE, 10u},
               {HS_NEW_CID, {0u, 1u, 0u, 0u}, 4u, EMBED_FALSE, 10u},
               {HS_REQUEST_CID, {1u}, 1u, EMBED_FALSE, 10u},
               {HS_REQUEST_CID, {1u, 1u}, 2u, EMBED_TRUE, 50u},
               {HS_NEW_CID, {0u, 0u}, 2u, EMBED_TRUE, 50u},
               {HS_NEW_CID, {0u, 5u, 0u, 0u}, 4u, EMBED_TRUE, 50u},
               {HS_NEW_CID, {0u, 2u, 2u, 1u, 0u}, 5u, EMBED_TRUE, 50u},
               {HS_NEW_CID, {0u, 2u, 1u, 1u, 2u}, 5u, EMBED_TRUE, 47u},
               {HS_NEW_CID, {0u, 0u, 0u}, 3u, EMBED_TRUE, 47u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); i++)
    {
        if (BAD[i].with_cid)
        {
            test_cid_handshake();
            client_follows();
        }
        else
        {
            both_up();
        }
        client_says(BAD[i].type, g_message, BAD[i].body, BAD[i].len);
        TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
        server_alert(BAD[i].alert);
        DtlsServerV.alert_args.c = &g_dtls;
        DtlsServer.alert(dtls_server_work);
        TEST_ASSERT_EQUAL_UINT8(BAD[i].alert, DtlsServerV.value);
    }
    // Sec 9: a client that has an empty ID can send no new one.
    test_cid_handshake();
    client_follows();
    g_dtls.peer_cid_len = 0u;
    client_says(HS_NEW_CID, g_message, IMMEDIATE, EMBED_SIZEOF(IMMEDIATE));
    TEST_ASSERT_EQUAL_UINT8(10u, g_dtls.alert);
    test_cid_handshake();
    client_follows();
    // An empty ID of the server is in no record. Thus the client cannot ask for more of them.
    const embed_u8 kept = g_dtls.local_cid_len;
    embed_u8 rec[64];
    embed_u8 message[16];
    const embed_word whole = DtlsHandshake.frag_build(dtls_handshake_work, HS_REQUEST_CID, g_message, 1u, 0u, ASKS, 1u,
                                                      message, EMBED_SIZEOF(message));
    TEST_ASSERT_TRUE(kept > 0u);
    g_dtls.local_cid_len = 0u;
    server_opens(rec, DtlsRecord.protect(dtls_record_work, &g_cw, 0u, PROTOCORE_DTLS_CT_HANDSHAKE, message, whole, rec,
                                         EMBED_SIZEOF(rec), EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT8(10u, g_dtls.alert);
}

// A record with a cut handshake header is a decode_error, and one with a message that is too long. A KeyUpdate ends its
// record.
void test_a_record_of_broken_messages_ends_the_connection(void)
{
    embed_u8 body[64] = {0u};
    both_up();
    client_puts(&g_cw, 0u, PROTOCORE_DTLS_CT_HANDSHAKE, body, 5u);
    TEST_ASSERT_EQUAL_UINT8(50u, g_dtls.alert);

    both_up();
    const embed_word one =
        DtlsHandshake.frag_build(dtls_handshake_work, HS_NEW_CID, g_message, 0xFFFFu, 0u, body, 1u, body + 32u, 32u);
    client_puts(&g_cw, 0u, PROTOCORE_DTLS_CT_HANDSHAKE, body + 32u, one);
    TEST_ASSERT_EQUAL_UINT8(50u, g_dtls.alert);

    both_up();
    embed_word two =
        DtlsHandshake.frag_build(dtls_handshake_work, HS_KEY_UPDATE, g_message, 1u, 0u, QUIET, 1u, body, 32u);
    two += DtlsHandshake.frag_build(dtls_handshake_work, HS_KEY_UPDATE, (embed_u16)(g_message + 1u), 1u, 0u, QUIET, 1u,
                                    body + two, 32u);
    client_puts(&g_cw, 0u, PROTOCORE_DTLS_CT_HANDSHAKE, body, two);
    TEST_ASSERT_EQUAL_UINT8(10u, g_dtls.alert);
}

// RFC 9147 sec 9: with cid_immediate, each later record has the first new ID that has room. A spare ID changes nothing.
// A request gets a NewConnectionId with no ID in it, as the section permits. A message can come in two records.
void test_rfc9147_s9_the_connection_id_messages(void)
{
    static const embed_u8 SPARE[5] = {0u, 2u, 1u, 0x77u, 1u};
    static const embed_u8 NEW[17] = {0u, 14u, 9u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 3u, 0xE1u, 0xE2u, 0xE3u, 0u};
    static const embed_u8 NEW_ID[3] = {0xE1u, 0xE2u, 0xE3u};
    static const embed_u8 NO_ID[3] = {0u, 0u, 1u};
    test_cid_handshake();
    client_follows();
    client_says(HS_NEW_CID, g_message++, SPARE, EMBED_SIZEOF(SPARE));
    (void)server_acks(0u, 3u, 0u);
    TEST_ASSERT_EQUAL_HEX8(0xC1u, g_dtls.peer_cid[0]);

    embed_u8 half[40];
    embed_word len = DtlsHandshake.frag_build(dtls_handshake_work, HS_NEW_CID, g_message, EMBED_SIZEOF(NEW), 10u,
                                              NEW + 10u, 7u, half, EMBED_SIZEOF(half));
    client_puts(&g_cw, g_cw_seq++, PROTOCORE_DTLS_CT_HANDSHAKE, half, len);
    (void)server_acks(0u, 3u, 1u); // This end kept the part.
    len = DtlsHandshake.frag_build(dtls_handshake_work, HS_NEW_CID, g_message++, EMBED_SIZEOF(NEW), 0u, NEW, 10u, half,
                                   EMBED_SIZEOF(half));
    client_puts(&g_cw, g_cw_seq++, PROTOCORE_DTLS_CT_HANDSHAKE, half, len);
    TEST_ASSERT_EQUAL_UINT8(3u, g_dtls.peer_cid_len);
    TEST_ASSERT_EQUAL_MEMORY(NEW_ID, g_out + 1u, 3u);
    (void)server_acks(0u, 3u, 2u);

    embed_u64 seq = 0u;
    g_dtls.update_due = EMBED_TRUE;
    client_says(HS_REQUEST_CID, g_message++, ASKS, 1u);
    const embed_word at = server_acks(0u, 3u, 3u);
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(at, HS_NEW_CID, NO_ID, EMBED_SIZEOF(NO_ID), &seq));
    client_acks(3u, seq);
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(0u, HS_KEY_UPDATE, QUIET, 1u, &seq)); // It had to wait.
    TEST_ASSERT_EQUAL_UINT64(3u, g_dtls.app_write.epoch);
}

// RFC 9147 sec 7: no ACK for a message that comes before its turn, because this end does not keep it.
void test_rfc9147_s7_a_message_ahead_of_its_turn_gets_no_ack(void)
{
    both_up();
    client_says(HS_KEY_UPDATE, (embed_u16)(g_message + 1u), QUIET, 1u);
    TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
    TEST_ASSERT_EQUAL_UINT64(3u, g_dtls.read_epoch);
    client_says(HS_KEY_UPDATE, g_message, QUIET, 1u);
    (void)server_acks(0u, 3u, 1u);
}

// RFC 9147 sec 4.5.3: a new key before the limit of records, and no record past it. Records that do not open count for
// each key. At one half of their limit the server asks for a new key of the client. Past the limit the connection ends.
void test_rfc9147_s4_5_3_the_limits_of_a_key(void)
{
    embed_u64 seq = 0u;
    both_up();
    g_dtls.tx_seq_app = 0x400000u - 1u;
    data_opens(&g_cw, g_cw_seq++);
    TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
    for (embed_u8 turn = 0u; turn < 2u; turn++)
    {
        DtlsServerV.seal_app_args.c = &g_dtls;
        DtlsServerV.seal_app_args.data = QUIET;
        DtlsServerV.seal_app_args.len = 1u;
        DtlsServerV.seal_app_args.out = g_out;
        DtlsServerV.seal_app_args.out_cap = EMBED_SIZEOF(g_out);
        DtlsServer.seal_app(dtls_server_work);
        TEST_ASSERT_TRUE(DtlsServerV.n > 0);
        TEST_ASSERT_EQUAL(turn == 1u, g_dtls.update_due);
    }
    g_dtls.tx_seq_app = 0x800000u;
    DtlsServer.seal_app(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);

    both_up();
    embed_u8 forged[32];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = forged, .val = 0xA5, .bytes = EMBED_SIZEOF(forged));
    forged[0] = 0x2B; // The epoch bits of 3, a number of 16 bits, and no length
    g_dtls.app_read[1].failed = 0x7FFFFFFFFull;
    server_opens(forged, EMBED_SIZEOF(forged));
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(0u, HS_KEY_UPDATE, ASKS, 1u, &seq));
    server_opens(forged, EMBED_SIZEOF(forged));
    TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
    g_dtls.app_read[1].failed = 0xFFFFFFFFFull;
    server_opens(forged, EMBED_SIZEOF(forged));
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_DONE, g_dtls.state);
    server_opens(forged, EMBED_SIZEOF(forged));
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
}

// RFC 9147 sec 8: a sender does not pass the epoch 2^48-1, and it does not answer a request there.
void test_rfc9147_s8_the_last_epoch_gets_no_key_update(void)
{
    both_up();
    g_dtls.app_write.epoch = 0xFFFFFFFFFFFFull;
    g_cr.epoch = 0xFFFFFFFFFFFFull;
    client_says(HS_KEY_UPDATE, g_message, ASKS, 1u);
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_acks(0u, 3u, 0u));
}

// RFC 8446 sec 6.1: a close_notify gets the one of this end, and no data behind it counts (RFC 9147 sec 5.10). A fatal
// alert ends the connection with no answer. A user_canceled asks for nothing.
void test_rfc9147_s5_10_the_alerts_of_the_client(void)
{
    static const embed_u8 CLOSE[2] = {1u, 0u};
    static const embed_u8 CANCELED[2] = {1u, 90u};
    static const embed_u8 FATAL[2] = {2u, 80u};
    embed_u8 plain[64];
    DtlsCiphertext info;
    both_up();
    client_puts(&g_cw, 0u, PROTOCORE_DTLS_CT_ALERT, CANCELED, 2u);
    data_opens(&g_cw, 1u);
    client_puts(&g_cw, 2u, PROTOCORE_DTLS_CT_ALERT, CLOSE, 2u);
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_said(0u, &info, plain));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, info.content_type);
    TEST_ASSERT_EQUAL_MEMORY(CLOSE, plain, 2u);
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
    client_puts(&g_cw, 3u, PROTOCORE_DTLS_CT_APPLICATION_DATA, CLOSE, 2u);
    TEST_ASSERT_FALSE(g_is_data);

    both_up();
    g_dtls.close_due = EMBED_TRUE;
    client_puts(&g_cw, 0u, PROTOCORE_DTLS_CT_APPLICATION_DATA, CLOSE, 2u);
    TEST_ASSERT_FALSE(g_is_data);
    for (embed_word len = 1u; len <= 2u; len++)
    {
        both_up();
        client_puts(&g_cw, 0u, PROTOCORE_DTLS_CT_ALERT, FATAL, len);
        TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
        TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
    }
}

// RFC 9147 sec 4.5.2: anyone can forge a record with no protection. One of them does not end a handshake that waits for
// the Finished, and it does not end a connection.
void test_rfc9147_s4_5_2_a_forged_plaintext_record_changes_nothing(void)
{
    embed_u8 message[40] = {TLS_HS_CLIENT_HELLO, 0u, 0u, 4u};
    embed_u8 rec[80];
    both_up();
    for (embed_u16 msg_seq = 0u; msg_seq < 4u; msg_seq++)
    {
        const embed_word len = plain_hs_record(rec, EMBED_SIZEOF(rec), message, 8u, msg_seq, msg_seq);
        TEST_ASSERT_TRUE(len > 0u);
        DtlsServerV.process_args.c = &g_dtls;
        DtlsServerV.process_args.dgram = rec;
        DtlsServerV.process_args.len = len;
        DtlsServerV.process_args.out = g_out;
        DtlsServerV.process_args.out_cap = EMBED_SIZEOF(g_out);
        DtlsServer.process(dtls_server_work);
        TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    }
    data_opens(&g_cw, 0u);
}

// A record that is no application record of this end goes to the handshake, and open_app takes none of it.
void test_the_records_of_an_application_epoch(void)
{
    both_up();
    static const embed_u8 FIRST[5] = {0x2Fu, 0x2Cu, 0x2Eu, 0x16u, 0x2Du};
    for (embed_word i = 0u; i < EMBED_SIZEOF(FIRST); i++)
    {
        DtlsServerV.is_app_args.c = &g_dtls;
        DtlsServerV.is_app_args.first = FIRST[i];
        DtlsServer.is_app(dtls_server_work);
        TEST_ASSERT_EQUAL(i == 0u, DtlsServerV.ok);
    }
    server_opens(FIRST, 0u);
    TEST_ASSERT_FALSE(g_is_data);
    server_opens(FIRST, 1u); // A record that ends in its header
    TEST_ASSERT_FALSE(g_is_data);
    client_puts(&g_cw, 0u, PROTOCORE_DTLS_CT_CHANGE_CIPHER_SPEC, ASKS, 1u);
    TEST_ASSERT_FALSE(g_is_data);
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_DONE, g_dtls.state);
    // After a KeyUpdate the epochs are 4 and 3. The bits of epoch 5 have no keys yet.
    g_cw_seq = 1u;
    client_says(HS_KEY_UPDATE, g_message, QUIET, 1u);
    for (embed_u8 bits = 0u; bits < 4u; bits++)
    {
        DtlsServerV.is_app_args.first = (embed_u8)(0x2Cu | bits);
        DtlsServer.is_app(dtls_server_work);
        TEST_ASSERT_EQUAL(bits == 0u || bits == 3u, DtlsServerV.ok);
    }
}

// RFC 9147 sec 7: an ACK that comes while nothing waits has no effect. A cut one has none, and one whose list is not a
// row of record numbers has none.
void test_rfc9147_s7_an_ack_that_names_nothing_changes_nothing(void)
{
    static const embed_u8 CUT[1] = {0u};
    static const embed_u8 SHORT_LIST[4] = {0u, 16u, 0u, 0u};
    static const embed_u8 ODD_LIST[6] = {0u, 4u, 0u, 0u, 0u, 3u};
    both_up();
    client_acks(3u, 0u);
    TEST_ASSERT_EQUAL_UINT64(3u, g_dtls.app_write.epoch);
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    client_puts(&g_cw, g_cw_seq++, PROTOCORE_DTLS_CT_ACK, CUT, EMBED_SIZEOF(CUT));
    client_puts(&g_cw, g_cw_seq++, PROTOCORE_DTLS_CT_ACK, SHORT_LIST, EMBED_SIZEOF(SHORT_LIST));
    client_puts(&g_cw, g_cw_seq++, PROTOCORE_DTLS_CT_ACK, ODD_LIST, EMBED_SIZEOF(ODD_LIST));
    TEST_ASSERT_TRUE(g_dtls.awaiting_reply);
    TEST_ASSERT_EQUAL_UINT64(3u, g_dtls.app_write.epoch);
}

// Two requests that come while a KeyUpdate waits for its ACK get one answer (RFC 8446 sec 4.6.3).
void test_more_requests_get_one_key_update(void)
{
    embed_u64 seq = 0u;
    both_up();
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    (void)server_message(server_acks(0u, 3u, 0u), HS_KEY_UPDATE, QUIET, 1u, &seq);
    for (embed_u8 turn = 0u; turn < 2u; turn++)
    {
        side_moves(&g_cw, g_cw_secret);
        g_cw_seq = 0u;
        client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    }
    side_moves(&g_cw, g_cw_secret);
    g_cw_seq = 0u;
    client_acks(3u, seq);
    side_moves(&g_cr, g_cr_secret);
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(0u, HS_KEY_UPDATE, QUIET, 1u, &seq));
    client_acks(4u, seq);
    TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
    TEST_ASSERT_FALSE(g_dtls.awaiting_reply);
}

// RFC 9147 sec 9: the server uses the first ID of the list. A request alone gets a NewConnectionId alone.
void test_rfc9147_s9_the_first_id_of_a_list_goes_first(void)
{
    static const embed_u8 TWO[7] = {0u, 4u, 1u, 0xA1u, 1u, 0xB1u, 0u};
    static const embed_u8 NO_ID[3] = {0u, 0u, 1u};
    embed_u64 seq = 0u;
    test_cid_handshake();
    client_follows();
    client_says(HS_NEW_CID, g_message++, TWO, EMBED_SIZEOF(TWO));
    TEST_ASSERT_EQUAL_UINT8(1u, g_dtls.peer_cid_len);
    TEST_ASSERT_EQUAL_HEX8(0xA1u, g_dtls.peer_cid[0]);
    client_says(HS_REQUEST_CID, g_message++, ASKS, 1u);
    const embed_word at = server_acks(0u, 3u, 1u);
    TEST_ASSERT_EQUAL_size_t(g_out_len, server_message(at, HS_NEW_CID, NO_ID, EMBED_SIZEOF(NO_ID), &seq));
    client_acks(3u, seq);
    TEST_ASSERT_EQUAL_size_t(0u, g_out_len);
}

// The records of the handshake epoch after the handshake. An ACK in one does not end the wait for the ACK of a
// KeyUpdate. A message that is not in the place of the Finished has no effect.
void test_the_handshake_epoch_after_the_handshake(void)
{
    embed_u8 server_ed_pub[32];
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    DtlsServerConfig cfg;
    server_cfg(&cfg, server_ed_pub);
    ClientSession st;
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, g_out, EMBED_SIZEOF(g_out)) > 0);
    client_follows();
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    TEST_ASSERT_TRUE(g_dtls.awaiting_reply);
    embed_u8 body[32];
    const DtlsRecordNumber named = {.epoch = 2u, .seq = 0u};
    const embed_word len = DtlsHandshake.ack_build(dtls_handshake_work, &named, 1u, body, EMBED_SIZEOF(body));
    TEST_ASSERT_EQUAL_INT(0, feed_epoch2_ack(&g_dtls, &st, 1u, body, len, g_out, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_TRUE(g_dtls.awaiting_reply);
    static const embed_u8 STRAY[5] = {TLS_HS_FINISHED, 0u, 0u, 1u, 0u};
    TEST_ASSERT_EQUAL_INT(
        0, feed_epoch2_msg(&g_dtls, &st, 2u, 9u, STRAY, EMBED_SIZEOF(STRAY), g_out, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_DONE, g_dtls.state);
}

// --- the flight of the server, as a client gets it ---------------------------------------------------------------

typedef struct
{
    embed_u8 epoch;
    embed_u64 seq;
    DtlsHsHeader head;
} SeenRecord;
static SeenRecord g_seen[64];
static embed_word g_seen_count;
static embed_word g_datagrams;
static embed_word g_largest;
static embed_u8 g_cert[1000];

// Read each record of one datagram of the server. The keys of the server open what it sent.
static void see_datagram(const embed_u8 *dgram, embed_word len)
{
    static embed_u8 plain[2048];
    DtlsRecordKeys keys = g_dtls.ep2_srv;
    embed_word at = 0u;
    g_datagrams++;
    g_largest = len > g_largest ? len : g_largest;
    while (at < len)
    {
        SeenRecord *const seen = &g_seen[g_seen_count++];
        TEST_ASSERT_TRUE(g_seen_count <= 64u);
        if ((dgram[at] & 0xE0u) != 0x20u)
        {
            DtlsPlaintext pt;
            const embed_word whole = DtlsRecord.plaintext_parse(dtls_record_work, dgram + at, len - at, &pt);
            TEST_ASSERT_TRUE(whole > 0u);
            TEST_ASSERT_TRUE(DtlsHandshake.header_parse(dtls_handshake_work, pt.fragment, pt.frag_len, &seen->head) >
                             0u);
            seen->epoch = 0u;
            seen->seq = pt.seq;
            at += whole;
            continue;
        }
        DtlsCiphertext info;
        const embed_word whole = ct_record_len(dgram + at, len - at, 0u);
        TEST_ASSERT_TRUE(whole > 0u);
        TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &keys, 0u, dgram + at, whole, plain,
                                              EMBED_SIZEOF(plain), &info, EMBED_NULL, 0u));
        TEST_ASSERT_TRUE(DtlsHandshake.header_parse(dtls_handshake_work, plain, info.pt_len, &seen->head) > 0u);
        seen->epoch = 2u;
        seen->seq = info.seq;
        at += whole;
    }
}

// Take the datagram that the call before gave in @p out, and then each one that the connection still owes.
static void see_send(embed_u8 *out, embed_word cap)
{
    g_seen_count = 0u;
    g_datagrams = 0u;
    g_largest = 0u;
    while (DtlsServerV.n > 0)
    {
        see_datagram(out, (embed_word)DtlsServerV.n);
        DtlsServerV.control_args.c = &g_dtls;
        DtlsServerV.control_args.out = out;
        DtlsServerV.control_args.out_cap = cap;
        DtlsServer.control(dtls_server_work);
    }
}

// Start a handshake with a certificate of 1000 octets on a path of @p pmtu octets. 0 is a path whose size nobody knows.
static void big_flight(embed_u16 pmtu, embed_u8 *out, embed_word cap)
{
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    static DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    cfg.cert_len = EMBED_SIZEOF(g_cert);
    cfg.pmtu = pmtu;
    const embed_word len =
        dtls_second_hello(SERVER_COOKIE_KEY, hello, build_client_hello(hello, client_pub), EMBED_NULL, 0, tw_t);
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, cap) > 0);
    see_send(out, cap);
}

static void timer_fires(embed_u8 *out, embed_word cap)
{
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    advance_ms((embed_u32)DtlsServerV.n);
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = out;
    DtlsServerV.on_timeout_args.out_cap = cap;
    DtlsServer.on_timeout(dtls_server_work);
    see_send(out, cap);
}

// The client acknowledges the records in @p numbers, under the keys of its handshake.
static embed_u64 g_ack_seq;
static void flight_acks(const DtlsRecordNumber *numbers, embed_word count, embed_u8 *out, embed_word cap)
{
    embed_u8 body[256];
    embed_u8 rec[300];
    DtlsRecordKeys keys = g_dtls.ep2_cli;
    const embed_word len = DtlsHandshake.ack_build(dtls_handshake_work, numbers, count, body, EMBED_SIZEOF(body));
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = DtlsRecord.protect(dtls_record_work, &keys, g_ack_seq++, PROTOCORE_DTLS_CT_ACK, body,
                                                      len, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0u);
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = cap;
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n >= 0);
    see_send(out, cap);
}

// RFC 9147 sec 4.3: "Each DTLS record MUST fit within a single datagram", and no datagram of the flight has more octets
// than the path takes. Sec 5.8.3: "DTLS stacks SHOULD NOT send more than 10 records in a single transmission." The rest
// of a longer flight goes out after an ACK, or with the timer.
void test_rfc9147_s5_8_3_a_flight_in_parts(void)
{
    static embed_u8 out[2048];
    g_ack_seq = 0u;
    big_flight(0u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(g_datagrams > 1u);
    TEST_ASSERT_TRUE(g_largest <= PROTOCORE_DTLS_PMTU_DEFAULT);
    TEST_ASSERT_EQUAL_size_t(5u, g_seen_count);

    big_flight(200u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(g_largest <= 200u);
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_DTLS_FLIGHT_RECORDS, g_seen_count);
    TEST_ASSERT_TRUE(g_dtls.flight_count > PROTOCORE_DTLS_FLIGHT_RECORDS);
    const embed_u8 last = g_dtls.flight_parts[g_dtls.flight_count - 1u].msg_type;
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_FINISHED, last);

    // All of them but the third one arrived. The next send has the third one, and then the rest.
    DtlsRecordNumber numbers[PROTOCORE_DTLS_FLIGHT_RECORDS];
    embed_word count = 0u;
    const embed_u32 lost = g_seen[2].head.frag_offset;
    for (embed_word at = 0u; at < g_seen_count; at++)
    {
        numbers[count] = (DtlsRecordNumber){.epoch = g_seen[at].epoch, .seq = g_seen[at].seq};
        count += at == 2u ? 0u : 1u;
    }
    const embed_word rest = g_dtls.flight_count - PROTOCORE_DTLS_FLIGHT_RECORDS;
    flight_acks(numbers, count, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(rest + 1u, g_seen_count);
    TEST_ASSERT_EQUAL_UINT32(lost, g_seen[0].head.frag_offset);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_FINISHED, g_seen[g_seen_count - 1u].head.msg_type);

    // With no ACK, the timer sends the rest first, and then the flight from its start.
    big_flight(200u, out, EMBED_SIZEOF(out));
    timer_fires(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(rest, g_seen_count);
    timer_fires(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(PROTOCORE_DTLS_FLIGHT_RECORDS, g_seen_count);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_SERVER_HELLO, g_seen[0].head.msg_type);
}

// RFC 9147 sec 4.4: "If repeated retransmissions do not result in a response, and the PMTU is unknown, subsequent
// retransmissions SHOULD back off to a smaller record size". Sec 7.2: "Implementations MUST treat a record as having
// been acknowledged if it appears in any ACK". Thus an ACK of the first send counts for the smaller records.
void test_rfc9147_s4_4_smaller_records_after_no_answer(void)
{
    static embed_u8 out[2048];
    DtlsRecordNumber numbers[5];
    g_ack_seq = 0u;
    big_flight(0u, out, EMBED_SIZEOF(out));
    for (embed_word at = 0u; at < 5u; at++)
    {
        numbers[at] = (DtlsRecordNumber){.epoch = g_seen[at].epoch, .seq = g_seen[at].seq};
    }
    timer_fires(out, EMBED_SIZEOF(out));
    timer_fires(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(5u, g_seen_count);
    timer_fires(out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(g_largest <= PROTOCORE_DTLS_PMTU_FLOOR);
    TEST_ASSERT_TRUE(g_seen_count > 5u);
    embed_u32 next = 0u; // the pieces of one message follow each other, with no gap
    for (embed_word at = 0u; at < g_seen_count; at++)
    {
        TEST_ASSERT_EQUAL_UINT32(next, g_seen[at].head.frag_offset);
        next = g_seen[at].head.frag_offset + g_seen[at].head.frag_length;
        next = next == g_seen[at].head.length ? 0u : next;
    }
    TEST_ASSERT_EQUAL_UINT32(0u, next);

    const embed_word cut = g_dtls.flight_count;
    flight_acks(&numbers[2], 1u, out, EMBED_SIZEOF(out)); // the Certificate of the first send
    TEST_ASSERT_EQUAL_size_t(4u, g_seen_count);
    TEST_ASSERT_TRUE(cut > 5u);
    flight_acks(numbers, 5u, out, EMBED_SIZEOF(out));
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n); // "the implementation MUST cancel all retransmissions of that flight"

    // A path whose size the caller gave has no smaller records.
    big_flight(1000u, out, EMBED_SIZEOF(out));
    const embed_word given = g_seen_count;
    timer_fires(out, EMBED_SIZEOF(out));
    timer_fires(out, EMBED_SIZEOF(out));
    timer_fires(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(given, g_seen_count);
}

// RFC 9147 sec 5.8.1: a client that sends its flight again did not get the answer. The server sends its flight again,
// and not a new one. It does that for the same ClientHello only, and not after an ACK of a part.
void test_rfc9147_s5_8_1_a_second_copy_of_the_hello(void)
{
    static embed_u8 out[2048];
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    embed_u8 other[256];
    embed_u8 rec[320];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    const embed_word len =
        dtls_second_hello(SERVER_COOKIE_KEY, hello, build_client_hello(hello, client_pub), EMBED_NULL, 0, tw_t);
    advance_ms(5u);
    const embed_word len2 =
        dtls_second_hello(SERVER_COOKIE_KEY, other, build_client_hello(other, client_pub), EMBED_NULL, 0, tw_t);
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, EMBED_SIZEOF(out)) > 0);
    see_send(out, EMBED_SIZEOF(out));
    const embed_word whole = g_seen_count;
    const embed_u64 sent = g_dtls.tx_seq_ep2;

    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
    DtlsServerV.process_args.len = plain_hs_record(rec, EMBED_SIZEOF(rec), other, len2, 1u, 2u);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n); // the cookie of another handshake
    DtlsServerV.process_args.len = plain_hs_record(rec, EMBED_SIZEOF(rec), hello, len, 1u, 3u);
    DtlsServer.process(dtls_server_work);
    see_send(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(whole, g_seen_count);
    TEST_ASSERT_EQUAL_UINT64(sent, g_seen[1].seq); // new record numbers
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DTLS_PTO_INITIAL_MS * 2, DtlsServerV.n);

    g_ack_seq = 0u;
    const DtlsRecordNumber first = {.epoch = 2u, .seq = 0u};
    flight_acks(&first, 1u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(whole - 1u, g_seen_count);
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len = plain_hs_record(rec, EMBED_SIZEOF(rec), hello, len, 1u, 4u);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
}

// RFC 9147 sec 7.1: a client that got no ServerHello can send "an ACK which does not contain any record numbers". It
// has no protection. Thus it counts one time, and the numbers in it count for nothing.
void test_rfc9147_s7_1_an_ack_with_no_keys(void)
{
    static embed_u8 out[2048];
    static const embed_u8 NAMED[18] = {0u, 16u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
    embed_u8 rec[64];
    big_flight(0u, out, EMBED_SIZEOF(out));
    for (embed_word turn = 0u; turn < 2u; turn++)
    {
        DtlsServerV.process_args.c = &g_dtls;
        DtlsServerV.process_args.dgram = rec;
        DtlsServerV.process_args.len = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_ACK, 0, 9u, NAMED,
                                                                  EMBED_SIZEOF(NAMED), rec, EMBED_SIZEOF(rec));
        DtlsServerV.process_args.out = out;
        DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
        DtlsServer.process(dtls_server_work);
        see_send(out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_size_t(turn == 0u ? 5u : 0u, g_seen_count);
    }
}

// The one datagram that a failed connection still owes is a record with a fatal alert, and it goes out one time.
static void assert_plain_alert(embed_u8 alert)
{
    embed_u8 out[64];
    DtlsPlaintext pt;
    DtlsServerV.control_args.c = &g_dtls;
    DtlsServerV.control_args.out = out;
    DtlsServerV.control_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.control(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    TEST_ASSERT_EQUAL_INT(DtlsServerV.n,
                          DtlsRecord.plaintext_parse(dtls_record_work, out, (embed_word)DtlsServerV.n, &pt));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, pt.content_type);
    TEST_ASSERT_EQUAL_size_t(2u, pt.frag_len);
    TEST_ASSERT_EQUAL_UINT8(2u, pt.fragment[0]);
    TEST_ASSERT_EQUAL_UINT8(alert, pt.fragment[1]);
    DtlsServer.control(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
}

// RFC 9147 sec 5.1, 5.3 and 5.5: three faults end the handshake with illegal_parameter, and the client gets that alert.
// They are a wrong cookie, a legacy_cookie with bytes in it, and a byte that changes in a fragment.
void test_rfc9147_the_client_gets_the_alert(void)
{
    static embed_u8 out[2048];
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    embed_u8 rec[320];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);

    embed_word len =
        dtls_second_hello(SERVER_COOKIE_KEY, hello, build_client_hello(hello, client_pub), EMBED_NULL, 0, tw_t);
    hello[len - 1u] ^= 1u;
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, EMBED_SIZEOF(out)));
    assert_plain_alert(47u);

    len = build_client_hello(hello, client_pub);
    embed_u8 with_cookie[256];
    // Octet 39 is the length of the legacy_cookie. One octet goes in behind it.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = with_cookie, .src = hello, .bytes = 40u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = with_cookie + 41u, .src = hello + 40u, .bytes = len - 40u);
    with_cookie[39] = 1u;
    with_cookie[40] = 0xAAu;
    with_cookie[3] = (embed_u8)(with_cookie[3] + 1u); // explicit cast: below 256
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, with_cookie, len + 1u, 0u, out, EMBED_SIZEOF(out)));
    assert_plain_alert(47u);

    len = build_client_hello(hello, client_pub);
    embed_u8 frag[128];
    DtlsServerV.init_args.c = &g_dtls;
    DtlsServerV.init_args.cfg = &cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0u;
    DtlsServer.init(dtls_server_work);
    for (embed_word turn = 0u; turn < 2u; turn++)
    {
        const embed_word part = DtlsHandshake.frag_build(dtls_handshake_work, hello[0], 0u, (embed_u32)(len - 4u), 0u,
                                                         hello + 4, 40u, frag, EMBED_SIZEOF(frag));
        DtlsServerV.process_args.c = &g_dtls;
        DtlsServerV.process_args.dgram = rec;
        DtlsServerV.process_args.len = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0,
                                                                  turn, frag, part, rec, EMBED_SIZEOF(rec));
        DtlsServerV.process_args.out = out;
        DtlsServerV.process_args.out_cap = EMBED_SIZEOF(out);
        DtlsServer.process(dtls_server_work);
        TEST_ASSERT_EQUAL_INT(turn == 0u ? 0 : -1, DtlsServerV.n);
        hello[20] ^= 1u;
    }
    assert_plain_alert(47u);
}

// RFC 9147 sec 6.1: after its flight, the server has keys that the client has too. The alert is in a record of epoch 2.
void test_an_alert_in_the_handshake_has_protection(void)
{
    static const embed_u8 WRONG[5] = {TLS_HS_CLIENT_HELLO, 0u, 0u, 1u, 0u};
    embed_u8 server_ed_pub[32];
    embed_u8 out[256];
    embed_u8 plain[64];
    DtlsServerConfig cfg;
    ClientSession st;
    DtlsCiphertext info;
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    server_cfg(&cfg, server_ed_pub);
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    TEST_ASSERT_EQUAL_INT(-1, feed_epoch2_msg(&g_dtls, &st, 0, 2, WRONG, EMBED_SIZEOF(WRONG), out, EMBED_SIZEOF(out)));
    DtlsServerV.control_args.c = &g_dtls;
    DtlsServerV.control_args.out = out;
    DtlsServerV.control_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.control(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &st.srv_hs_read, 4u, out, (embed_word)DtlsServerV.n, plain,
                                          EMBED_SIZEOF(plain), &info, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, info.content_type);
    TEST_ASSERT_EQUAL_UINT8(2u, plain[0]);
    TEST_ASSERT_EQUAL_UINT8(10u, plain[1]);
}

// RFC 9147 sec 5: "DTLS servers MUST NOT echo the "legacy_session_id" value from the client". Neither the
// HelloRetryRequest nor the ServerHello has it.
void test_rfc9147_s5_no_message_echoes_the_session_id(void)
{
    static embed_u8 out[2048];
    embed_u8 client_pub[32];
    embed_u8 plain_hello[256];
    embed_u8 hello[320];
    DtlsServerConfig cfg;
    DtlsPlaintext pt;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    const embed_word len = build_client_hello(plain_hello, client_pub);
    // Octet 38 is the length of the session ID. Four octets go in behind it.
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hello, .src = plain_hello, .bytes = 39u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = hello + 39u, .val = 0x5Au, .bytes = 4u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hello + 43u, .src = plain_hello + 39u, .bytes = len - 39u);
    hello[38] = 4u;
    hello[3] = (embed_u8)(hello[3] + 4u); // explicit cast: the length stays below 256
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, len + 4u, 0u, out, EMBED_SIZEOF(out)) > 0);
    TEST_ASSERT_TRUE(DtlsRecord.plaintext_parse(dtls_record_work, out, (embed_word)DtlsServerV.n, &pt) > 0u);
    TEST_ASSERT_EQUAL_MEMORY(protocore_tls13_hrr_random, pt.fragment + PROTOCORE_DTLS_HS_HDR_LEN + 2u, 32);
    TEST_ASSERT_EQUAL_UINT8(0u, pt.fragment[PROTOCORE_DTLS_HS_HDR_LEN + 34u]);

    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_u8 message[512];
    embed_word cookie_len = 0u;
    const embed_word retry = frag_to_tls(pt.fragment, pt.frag_len, message);
    TEST_ASSERT_TRUE(hrr_cookie(message, retry, cookie, &cookie_len));
    Buf b = {hello, len + 4u};
    b16(&b, 0x002c);
    b16(&b, (embed_u16)(cookie_len + 2u)); // explicit casts: a cookie has 128 octets at most
    b16(&b, (embed_u16)cookie_len);
    bmem(&b, cookie, cookie_len);
    Buf extensions = {hello, 50u};
    b16(&extensions, (embed_u16)(b.n - 52u));
    Buf body = {hello, 2u};
    b16(&body, (embed_u16)(b.n - 4u));
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, b.n, 1u, out, EMBED_SIZEOF(out)) > 0);
    TEST_ASSERT_TRUE(DtlsRecord.plaintext_parse(dtls_record_work, out, (embed_word)DtlsServerV.n, &pt) > 0u);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_SERVER_HELLO, pt.fragment[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, pt.fragment[PROTOCORE_DTLS_HS_HDR_LEN + 34u]);
}

// A derivation with no room in the pool leaves keys that are not ready. They protect nothing and open nothing, and the
// handshake ends with internal_error.
void test_keys_with_no_room_are_not_ready(void)
{
    static embed_u8 out[2048];
    static const embed_u8 SECRET[32] = {7u};
    embed_u8 rec[64];
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    DtlsRecordKeys good;
    DtlsRecordKeys bad;
    DtlsCiphertext info;
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    const embed_word len =
        dtls_second_hello(SERVER_COOKIE_KEY, hello, build_client_hello(hello, client_pub), EMBED_NULL, 0, tw_t);
    DtlsRecord.keys_derive(dtls_record_work, &good, DTLS_CIPHER_AES_128_GCM_SHA256, 3u, SECRET);
    TEST_ASSERT_TRUE(good.ready);
    bad = good;
    const embed_word sealed = DtlsRecord.protect(dtls_record_work, &good, 0u, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                                 SECRET, 8u, rec, EMBED_SIZEOF(rec), EMBED_NULL, 0u);
    TEST_ASSERT_TRUE(sealed > 0u);

    const MaxSecurityGuard *const guard = protocore_secure_guard();
    void *const hog = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(hog);
    DtlsRecord.keys_derive(dtls_record_work, &bad, DTLS_CIPHER_AES_128_GCM_SHA256, 3u, SECRET);
    const int result = message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, EMBED_SIZEOF(out));
    guard->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_FALSE(bad.ready);
    TEST_ASSERT_EQUAL_size_t(0u, DtlsRecord.protect(dtls_record_work, &bad, 1u, PROTOCORE_DTLS_CT_APPLICATION_DATA,
                                                    SECRET, 8u, out, EMBED_SIZEOF(out), EMBED_NULL, 0u));
    TEST_ASSERT_FALSE(
        DtlsRecord.unprotect(dtls_record_work, &bad, 0u, rec, sealed, out, EMBED_SIZEOF(out), &info, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_INT(-1, result);
    assert_plain_alert(80u);
}

// RFC 9147 sec 4: "If the second or later record has a connection ID which does not correspond to the same association
// used for previous records, the rest of the datagram MUST be discarded."
void test_rfc9147_s4_another_connection_id_ends_the_datagram(void)
{
    embed_u8 dgram[256];
    test_cid_handshake();
    client_follows();
    static const embed_u8 DATA[4] = {1u, 2u, 3u, 4u};
    const embed_word whole = DtlsRecord.protect(dtls_record_work, &g_cw, 0u, PROTOCORE_DTLS_CT_APPLICATION_DATA, DATA,
                                                4u, dgram, EMBED_SIZEOF(dgram), g_dtls.local_cid, g_dtls.local_cid_len);
    dgram[1] ^= 1u;
    server_opens(dgram, whole);
    TEST_ASSERT_FALSE(g_is_data);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.open_app_args.c = &g_dtls;
    DtlsServerV.open_app_args.rec = dgram;
    DtlsServerV.open_app_args.rec_len = whole;
    DtlsServer.open_app(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n); // no length: the walk of the datagram ends here
    dgram[1] ^= 1u;
    server_opens(dgram, whole);
    TEST_ASSERT_TRUE(g_is_data);
}

// RFC 9147 sec 5.8.2: an exchange with no second copy sets the timer to 1.5 times its time. After a quiet time of 10
// times the timer, the first value comes back.
void test_rfc9147_s5_8_2_the_timer_follows_the_path(void)
{
    embed_u8 server_ed_pub[32];
    embed_u8 out[256];
    DtlsServerConfig cfg;
    ClientSession st;
    embed_u64 seq = 0u;
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    server_cfg(&cfg, server_ed_pub);
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    advance_ms(199u);
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    TEST_ASSERT_EQUAL_UINT32(300u, g_dtls.pto_ms);
    g_cw = st.cli_app_write;
    g_cr = st.cli_app_read;
    g_cw_seq = 0u;
    g_message = 3u;
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(300, DtlsServerV.n);
    TEST_ASSERT_TRUE(server_message(server_acks(0u, 3u, 0u), HS_KEY_UPDATE, QUIET, 1u, &seq) > 0u);

    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    advance_ms(199u);
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    advance_ms(3000u);
    g_cw = st.cli_app_write;
    g_cr = st.cli_app_read;
    g_cw_seq = 0u;
    g_message = 3u;
    client_says(HS_KEY_UPDATE, g_message++, ASKS, 1u);
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DTLS_PTO_INITIAL_MS, DtlsServerV.n);
}

// What greet makes of each datagram (RFC 9147 sec 5.1). A pool with no room gives no answer.
void test_rfc9147_s5_1_the_gate_reads_a_first_datagram(void)
{
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    embed_u8 rec[320];
    embed_u8 frag[128];
    embed_u8 out[512];
    DtlsPlaintext pt;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    embed_word len = build_client_hello(hello, client_pub);
    DtlsServerV.greet_args = (DtlsServerGreetArgs){.cookie_key = SERVER_COOKIE_KEY,
                                                   .peer_addr = TEST_PEER_ADDR,
                                                   .peer_addr_len = EMBED_SIZEOF(TEST_PEER_ADDR),
                                                   .dgram = rec,
                                                   .out = out,
                                                   .out_cap = EMBED_SIZEOF(out)};
    DtlsServerV.greet_args.len = 1u;
    rec[0] = PROTOCORE_DTLS_CT_HANDSHAKE;
    DtlsServer.greet(dtls_server_work); // half of a header
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_NONE, DtlsServerV.hello);
    DtlsServerV.greet_args.len = plain_hs_record(rec, EMBED_SIZEOF(rec), hello, len, 2u, 0u);
    DtlsServer.greet(dtls_server_work); // no ClientHello has this message_seq
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_NONE, DtlsServerV.hello);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);

    const embed_word part = DtlsHandshake.frag_build(dtls_handshake_work, hello[0], 0u, (embed_u32)(len - 4u), 0u,
                                                     hello + 4, 40u, frag, EMBED_SIZEOF(frag));
    DtlsServerV.greet_args.len = DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 0u, frag,
                                                            part, rec, EMBED_SIZEOF(rec));
    DtlsServer.greet(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_PART, DtlsServerV.hello);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);

    DtlsServerV.greet_args.len = plain_hs_record(rec, EMBED_SIZEOF(rec), hello, len, 0u, 7u);
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    void *const hog = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    DtlsServer.greet(dtls_server_work);
    guard->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_NONE, DtlsServerV.hello);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServer.greet(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_ANSWERED, DtlsServerV.hello);
    TEST_ASSERT_TRUE(DtlsRecord.plaintext_parse(dtls_record_work, out, (embed_word)DtlsServerV.n, &pt) > 0u);
    TEST_ASSERT_EQUAL_UINT64(7u, pt.seq); // the number of the ClientHello
    // RFC 8446 sec 4.2.8: the client refuses a HelloRetryRequest that names the group of a share it sent. Octet 46 of
    // the body has the type of the extension behind supported_versions: the cookie, or the group for a client with no
    // share.
    TEST_ASSERT_EQUAL_HEX8(0x2Cu, pt.fragment[PROTOCORE_DTLS_HS_HDR_LEN + 47u]);
    embed_u8 no_share[256];
    const embed_word no_share_len = build_client_hello_ex(no_share, client_pub, EMBED_FALSE, EMBED_NULL, 0, EMBED_NULL,
                                                          0, EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    DtlsServerV.greet_args.len = plain_hs_record(rec, EMBED_SIZEOF(rec), no_share, no_share_len, 0u, 7u);
    DtlsServer.greet(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsRecord.plaintext_parse(dtls_record_work, out, (embed_word)DtlsServerV.n, &pt) > 0u);
    TEST_ASSERT_EQUAL_HEX8(0x33u, pt.fragment[PROTOCORE_DTLS_HS_HDR_LEN + 47u]);
    TEST_ASSERT_EQUAL_HEX8(0x1Du, pt.fragment[PROTOCORE_DTLS_HS_HDR_LEN + 51u]); // x25519
    TEST_ASSERT_EQUAL_MEMORY(protocore_tls13_hrr_random, pt.fragment + PROTOCORE_DTLS_HS_HDR_LEN + 2u, 32);

    len = dtls_second_hello(SERVER_COOKIE_KEY, hello, len, TEST_PEER_ADDR, EMBED_SIZEOF(TEST_PEER_ADDR), tw_t);
    DtlsServerV.greet_args.len = plain_hs_record(rec, EMBED_SIZEOF(rec), hello, len, 1u, 8u);
    DtlsServer.greet(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_PROVEN, DtlsServerV.hello);
    TEST_ASSERT_EQUAL_UINT64(Clock.ms, DtlsServerV.hello_ms);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    advance_ms(60001u); // a cookie is good for 60 seconds
    DtlsServer.greet(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_ANSWERED, DtlsServerV.hello);
    TEST_ASSERT_EQUAL_INT(15, DtlsServerV.n);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, out[0]);
    TEST_ASSERT_EQUAL_UINT8(2u, out[13]);
    TEST_ASSERT_EQUAL_UINT8(47u, out[14]);
}

// Give the connection one datagram, and take each datagram that it then owes.
static void server_takes(const embed_u8 *dgram, embed_word len, embed_u8 *out, embed_word cap)
{
    DtlsServerV.process_args.c = &g_dtls;
    DtlsServerV.process_args.dgram = dgram;
    DtlsServerV.process_args.len = len;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = cap;
    DtlsServer.process(dtls_server_work);
    see_send(out, cap);
}

// The largest certificate that fits its message. Its fragment has the header of a fragment in front of it. The flight
// has each byte of the message.
void test_the_largest_certificate_goes_out_whole(void)
{
    static embed_u8 out[2048];
    static embed_u8 cert[1011];
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, cert);
    const embed_word len =
        dtls_second_hello(SERVER_COOKIE_KEY, hello, build_client_hello(hello, client_pub), EMBED_NULL, 0, tw_t);
    for (embed_word size = 990u; size <= EMBED_SIZEOF(cert); size++)
    {
        cfg.cert_len = size;
        TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, EMBED_SIZEOF(out)) > 0);
        see_send(out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_size_t(5u, g_seen_count);
        TEST_ASSERT_EQUAL_UINT32(size + 9u, g_seen[2].head.length);
        TEST_ASSERT_EQUAL_UINT32(size + 9u, g_seen[2].head.frag_length);
    }
}

// An ACK can name a record that this flight did not send, one of another epoch, and one that is too old. The flight
// stays as it is.
void test_an_ack_of_other_records(void)
{
    static embed_u8 out[2048];
    static const DtlsRecordNumber OTHER[4] = {{1u, 0u}, {2u, 999u}, {0u, 3u}, {0u, 5000u}};
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    embed_u8 rec[320];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    const embed_word len =
        dtls_second_hello(SERVER_COOKIE_KEY, hello, build_client_hello(hello, client_pub), EMBED_NULL, 0, tw_t);
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, len, 9u, out, EMBED_SIZEOF(out)) == 0);
    server_takes(rec, plain_hs_record(rec, EMBED_SIZEOF(rec), hello, len, 1u, 1000u), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(5u, g_seen_count);
    TEST_ASSERT_EQUAL_UINT64(1000u, g_seen[0].seq);
    g_ack_seq = 0u;
    flight_acks(OTHER, 4u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0u, g_seen_count);
    for (embed_u8 at = 0u; at < g_dtls.flight_count; at++)
    {
        TEST_ASSERT_FALSE(g_dtls.flight_parts[at].acked);
    }
}

// A record with a connection ID, on a connection that has none, and one that ends in its ID. The walk of the datagram
// ends at each.
void test_a_connection_id_that_nobody_agreed_on(void)
{
    static const embed_u8 WITH_ID[24] = {0x3Eu, 1u, 2u, 3u, 4u};
    static embed_u8 out[2048];
    big_flight(0u, out, EMBED_SIZEOF(out));
    server_takes(WITH_ID, EMBED_SIZEOF(WITH_ID), out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0u, g_seen_count);
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_WAIT_FINISHED, g_dtls.state);

    test_cid_handshake();
    client_follows();
    static const embed_u8 CUT[3] = {0x3Fu, 1u, 2u};
    server_opens(CUT, EMBED_SIZEOF(CUT));
    TEST_ASSERT_FALSE(g_is_data);
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_DONE, g_dtls.state);
}

// The answer to a flight comes late, and no timer ran before it. The timer stays at its largest value or below it.
void test_a_late_answer_sets_the_largest_timer(void)
{
    embed_u8 server_ed_pub[32];
    embed_u8 out[256];
    DtlsServerConfig cfg;
    ClientSession st;
    ed25519.public_key(tw, SERVER_ED_SEED, server_ed_pub);
    server_cfg(&cfg, server_ed_pub);
    TEST_ASSERT_TRUE(run_to_finished(&g_dtls, &cfg, &st));
    advance_ms(50000u);
    TEST_ASSERT_TRUE(feed_client_finished(&g_dtls, &st, 0, out, EMBED_SIZEOF(out)) > 0);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_DTLS_PTO_MAX_MS, g_dtls.pto_ms);
}

// A cookie with the MAC of this server and a payload that this server does not make (RFC 9147 sec 5.1).
void test_a_cookie_with_another_payload(void)
{
    static const embed_u8 PAYLOAD[1] = {1u};
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    embed_u8 out[256];
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    const embed_word cookie_len =
        DtlsHandshake.cookie_make(dtls_handshake_work, tw, SERVER_COOKIE_KEY, Clock.ms, PAYLOAD, EMBED_SIZEOF(PAYLOAD),
                                  EMBED_NULL, 0, cookie, EMBED_SIZEOF(cookie));
    const embed_word len = build_client_hello_ex(hello, client_pub, EMBED_TRUE, cookie, cookie_len, EMBED_NULL, 0,
                                                 EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, EMBED_SIZEOF(out)));
    assert_plain_alert(47u);
}

// A client sends its ClientHello again and again. After the last copy of the flight, no message of the client starts
// one more, and the timer ends the connection.
void test_the_copies_of_a_flight_have_an_end(void)
{
    static embed_u8 out[2048];
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    embed_u8 rec[320];
    DtlsServerConfig cfg;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    const embed_word len =
        dtls_second_hello(SERVER_COOKIE_KEY, hello, build_client_hello(hello, client_pub), EMBED_NULL, 0, tw_t);
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, EMBED_SIZEOF(out)) > 0);
    see_send(out, EMBED_SIZEOF(out));
    const embed_word whole = plain_hs_record(rec, EMBED_SIZEOF(rec), hello, len, 1u, 2u);
    for (embed_word copy = 0u; copy < PROTOCORE_DTLS_MAX_RETRANSMITS; copy++)
    {
        server_takes(rec, whole, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_size_t(5u, g_seen_count);
    }
    server_takes(rec, whole, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0u, g_seen_count);
    g_ack_seq = 0u;
    const DtlsRecordNumber last = {.epoch = 2u, .seq = g_dtls.tx_seq_ep2 - 1u};
    flight_acks(&last, 1u, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0u, g_seen_count);
    timer_fires(out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
}

// Five records in the clear are no second copy of the ClientHello. They are a cut header, another message, the first
// ClientHello, a fragment, and a message that is too long. The gate reads each of them also.
void test_a_record_that_is_no_copy_of_the_hello(void)
{
    static embed_u8 out[2048];
    static embed_u8 body[1100];
    static embed_u8 rec[1200];
    static embed_u8 frag[1150];
    static const struct
    {
        embed_u8 type;
        embed_u16 msg_seq;
        embed_u32 whole;
        embed_u32 part;
        embed_word cut; // the octets of the fragment header that go out, or 0 for all of it
        DtlsHello gate;
    } CASES[5] = {{TLS_HS_CLIENT_HELLO, 1u, 40u, 40u, 6u, DTLS_HELLO_NONE},
                  {TLS_HS_FINISHED, 1u, 40u, 40u, 0u, DTLS_HELLO_NONE},
                  {TLS_HS_CLIENT_HELLO, 0u, 40u, 40u, 0u, DTLS_HELLO_ANSWERED},
                  {TLS_HS_CLIENT_HELLO, 1u, 40u, 20u, 0u, DTLS_HELLO_PART},
                  {TLS_HS_CLIENT_HELLO, 1u, 1100u, 1100u, 0u, DTLS_HELLO_PART}};
    big_flight(0u, out, EMBED_SIZEOF(out));
    for (embed_word i = 0u; i < 5u; i++)
    {
        const embed_word made =
            DtlsHandshake.frag_build(dtls_handshake_work, CASES[i].type, CASES[i].msg_seq, CASES[i].whole, 0u, body,
                                     CASES[i].part, frag, EMBED_SIZEOF(frag));
        const embed_word len =
            DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, 3u, frag,
                                       CASES[i].cut != 0u ? CASES[i].cut : made, rec, EMBED_SIZEOF(rec));
        server_takes(rec, len, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_size_t(0u, g_seen_count);
        TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_WAIT_FINISHED, g_dtls.state);
        DtlsServerV.greet_args = (DtlsServerGreetArgs){
            .cookie_key = SERVER_COOKIE_KEY, .dgram = rec, .len = len, .out = out, .out_cap = EMBED_SIZEOF(out)};
        DtlsServer.greet(dtls_server_work);
        TEST_ASSERT_EQUAL_UINT8(CASES[i].gate, DtlsServerV.hello);
        if (i == 0u)
        {
            continue;
        }
        rec[4] = 1u; // the epoch. No record in the clear has epoch 1
        DtlsServer.greet(dtls_server_work);
        TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_NONE, DtlsServerV.hello);
    }
    rec[0] = PROTOCORE_DTLS_CT_ALERT;
    rec[4] = 0u;
    DtlsServer.greet(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(DTLS_HELLO_NONE, DtlsServerV.hello);
}

// The client has the whole flight. An ACK in the clear then starts no send.
void test_an_ack_with_no_keys_after_the_flight(void)
{
    static embed_u8 out[2048];
    static const embed_u8 EMPTY[2] = {0u, 0u};
    DtlsRecordNumber numbers[5];
    embed_u8 rec[32];
    big_flight(0u, out, EMBED_SIZEOF(out));
    for (embed_word at = 0u; at < 5u; at++)
    {
        numbers[at] = (DtlsRecordNumber){.epoch = g_seen[at].epoch, .seq = g_seen[at].seq};
    }
    g_ack_seq = 0u;
    flight_acks(numbers, 5u, out, EMBED_SIZEOF(out));
    server_takes(rec,
                 DtlsRecord.plaintext_build(dtls_record_work, PROTOCORE_DTLS_CT_ACK, 0, 9u, EMPTY, EMBED_SIZEOF(EMPTY),
                                            rec, EMBED_SIZEOF(rec)),
                 out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(0u, g_seen_count);
}

// The pool has no room when a KeyUpdate needs the next keys. The connection ends with internal_error, in each
// direction.
void test_a_key_update_with_no_room_ends_the_connection(void)
{
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    embed_u64 seq = 0u;
    both_up();
    void *hog = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    client_says(HS_KEY_UPDATE, g_message, QUIET, 1u);
    guard->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
    TEST_ASSERT_EQUAL_UINT8(80u, g_dtls.alert);

    both_up();
    client_says(HS_KEY_UPDATE, g_message, ASKS, 1u);
    side_moves(&g_cw, g_cw_secret);
    g_cw_seq = 0u;
    TEST_ASSERT_TRUE(server_message(server_acks(0u, 3u, 0u), HS_KEY_UPDATE, QUIET, 1u, &seq) > 0u);
    hog = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    client_acks(3u, seq);
    guard->buf_release(hog, protocore_secure_owner());
    TEST_ASSERT_EQUAL_UINT8(DTLS_CONN_STATE_FAILED, g_dtls.state);
    TEST_ASSERT_EQUAL_UINT8(80u, g_dtls.alert);
    TEST_ASSERT_TRUE(g_out_len > 0u); // the alert goes out under the keys of the handshake
}

// RFC 9146: the alert of a handshake with connection IDs has the ID of the client.
void test_an_alert_with_a_connection_id(void)
{
    static const embed_u8 CID[2] = {0xD1u, 0xD2u};
    static const embed_u8 WRONG[1] = {0u};
    static embed_u8 out[2048];
    embed_u8 client_pub[32];
    embed_u8 hello[256];
    embed_u8 frag[32];
    embed_u8 rec[64];
    embed_u8 plain[32];
    DtlsServerConfig cfg;
    DtlsCiphertext info;
    x25519.public_key(tw, CLIENT_X25519_PRIV, client_pub);
    server_cfg(&cfg, g_cert);
    embed_word len = build_client_hello_ex(hello, client_pub, EMBED_TRUE, EMBED_NULL, 0, CID, EMBED_SIZEOF(CID),
                                           EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
    len = dtls_second_hello(SERVER_COOKIE_KEY, hello, len, EMBED_NULL, 0, tw_t);
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, len, 1u, out, EMBED_SIZEOF(out)) > 0);
    DtlsRecordKeys write = g_dtls.ep2_cli;
    DtlsRecordKeys read = g_dtls.ep2_srv;
    const embed_word whole = DtlsHandshake.frag_build(dtls_handshake_work, TLS_HS_CLIENT_HELLO, 2u, 1u, 0u, WRONG, 1u,
                                                      frag, EMBED_SIZEOF(frag));
    DtlsServerV.process_args.dgram = rec;
    DtlsServerV.process_args.len =
        DtlsRecord.protect(dtls_record_work, &write, 0u, PROTOCORE_DTLS_CT_HANDSHAKE, frag, whole, rec,
                           EMBED_SIZEOF(rec), g_dtls.local_cid, g_dtls.local_cid_len);
    DtlsServer.process(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.control_args.c = &g_dtls;
    DtlsServerV.control_args.out = out;
    DtlsServerV.control_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.control(dtls_server_work);
    TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &read, 4u, out, (embed_word)DtlsServerV.n, plain,
                                          EMBED_SIZEOF(plain), &info, CID, EMBED_SIZEOF(CID)));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_DTLS_CT_ALERT, info.content_type);
    TEST_ASSERT_EQUAL_UINT8(10u, plain[1]);
}

// The test of an address needs a connection that is up and a key that can still change. Each copy of its message has an
// end, and a copy that does not fit counts for no address.
void test_the_message_that_tests_an_address(void)
{
    embed_u8 out[128];
    DtlsServerV.probe_args.c = &g_dtls;
    DtlsServerV.probe_args.out = out;
    DtlsServerV.probe_args.out_cap = EMBED_SIZEOF(out);
    both_up();
    g_dtls.state = DTLS_CONN_STATE_WAIT_FINISHED;
    DtlsServer.probe(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    g_dtls.state = DTLS_CONN_STATE_DONE;
    g_dtls.app_write.epoch = 0xFFFFFFFFFFFFull;
    DtlsServer.probe(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    g_dtls.app_write.epoch = 3u;

    DtlsServerV.probe_args.out_cap = 4u;
    DtlsServer.probe(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    TEST_ASSERT_EQUAL_UINT32(0u, g_dtls.probe_copies);
    DtlsServerV.probe_args.out_cap = EMBED_SIZEOF(out);
    for (embed_word copy = 0u; copy < PROTOCORE_DTLS_MAX_RETRANSMITS; copy++)
    {
        DtlsServer.probe(dtls_server_work);
        TEST_ASSERT_TRUE(DtlsServerV.n > 0);
    }
    TEST_ASSERT_EQUAL_UINT32(((1u << PROTOCORE_DTLS_MAX_RETRANSMITS) - 1u) << 1u, g_dtls.probe_copies);
    DtlsServer.probe(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
}
