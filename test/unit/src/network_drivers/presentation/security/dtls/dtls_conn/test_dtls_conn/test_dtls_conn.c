// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h"
#include "network_drivers/presentation/security/dtls/dtls_handshake/dtls_handshake.h"
#include "network_drivers/presentation/security/dtls/dtls_record/dtls_record.h"
#include "network_drivers/tls/key_schedule/key_schedule.h"
#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "server/clock/clock.h"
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

// Move time the way a service pass does: the source advances, then ONE read stamps Clock.ms, which
// is what every reader in the library sees. Clock.set_ms installs the source and does NOT stamp. Thus
// advancing g_ms alone leaves the connection polling the same instant and no PTO ever elapses.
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
    if (with_keyshare)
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

// Takes the caller's transcript and keeps feeding it. No caller reads it back afterwards. Thus this
// runs on the context itself and not the hand-rebased copy it used to fork.
static void complete_handshake_from_flight(DtlsConn *conn, embed_u8 *tr, embed_u16 cfin_msg_seq, const embed_u8 *flight,
                                           embed_word fl, const embed_u8 *client_cid, embed_word client_cid_len,
                                           embed_bool expect_rpk, embed_u64 first_seq)
{
    embed_word off = 0;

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
        DtlsHandshake.frag_build(dtls_handshake_work, cfin[0], cfin_msg_seq, (embed_u32)(cfin_len - 4), 0, cfin + 4,
                                 (embed_u32)(cfin_len - 4), cfin_frag, EMBED_SIZEOF(cfin_frag));
    embed_word cff = dtls_handshake_n;
    embed_u8 cfin_rec[128];
    dtls_record_n = DtlsRecord.protect(dtls_record_work, &cli_write, 0, PROTOCORE_DTLS_CT_HANDSHAKE, cfin_frag, cff,
                                       cfin_rec, EMBED_SIZEOF(cfin_rec), scid_len ? scid : EMBED_NULL, scid_len);
    embed_word cfr = dtls_record_n;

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

    TEST_ASSERT_EQUAL_MEMORY(cli_app_read.iv, srv_app_write->iv, 12);
    TEST_ASSERT_EQUAL_MEMORY(cli_app_write.iv, srv_app_read->iv, 12);
    assert_ctx_match(cli_app_read.gcm, srv_app_write->gcm);
    assert_ctx_match(cli_app_write.gcm, srv_app_read->gcm);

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
    sha256.begin(tr);
    sha256.take(tr, ch, ch_len);

    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 0, (embed_u32)(ch_len - 4), 0, ch + 4,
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

    complete_handshake_from_flight(&g_dtls, tr, 1, flight, (embed_word)fl, EMBED_NULL, 0, EMBED_FALSE, 0);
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
    sha256.begin(tr);
    sha256.take(tr, ch, ch_len);

    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 0, (embed_u32)(ch_len - 4), 0, ch + 4,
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

    complete_handshake_from_flight(&g_dtls, tr, 1, flight, (embed_word)fl, EMBED_NULL, 0, EMBED_TRUE, 0);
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
    sha256.begin(tr);
    sha256.take(tr, ch, ch_len);

    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 0, (embed_u32)(ch_len - 4), 0, ch + 4,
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

    complete_handshake_from_flight(&g_dtls, tr, 1, flight, (embed_word)fl, client_cid, EMBED_SIZEOF(client_cid),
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
    *tr = tw_tr; // NOT tw: that is the shared work borrow every other call here is handed, and
                 // the next one to take it would overwrite the running transcript
    sha256.begin(*tr);
    sha256.take(*tr, ch, ch_len);
    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 0, (embed_u32)(ch_len - 4), 0, ch + 4,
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

    // RFC 9147 sec 4.2 computes the per-record nonce from the sequence number. Thus a retransmission
    // carries NEW sequence numbers and not repeating the first flight's - repeating them would
    // reuse an AES-GCM nonce under the same key. Count what the first flight already spent, and the
    // walk below then proves the retransmit continues past it and not starting over.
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
    complete_handshake_from_flight(&g_dtls, tr, 1, rflight, (embed_word)rfl, EMBED_NULL, 0, EMBED_FALSE, sent);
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

    static const int PTO_MS[PROTOCORE_DTLS_MAX_RETRANSMITS] = {2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000};
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(1000, DtlsServerV.n);
    for (int i = 0; i < PROTOCORE_DTLS_MAX_RETRANSMITS; i++)
    {
        advance_ms(PROTOCORE_DTLS_PTO_MAX_MS + 1000);
        DtlsServerV.on_timeout_args.c = &g_dtls;
        DtlsServerV.on_timeout_args.out = rflight;
        DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(rflight);
        DtlsServer.on_timeout(dtls_server_work);
        TEST_ASSERT_TRUE(DtlsServerV.n > 0);
        DtlsServerV.timeout_ms_args.c = &g_dtls;
        DtlsServer.timeout_ms(dtls_server_work);
        TEST_ASSERT_EQUAL_INT(PTO_MS[i], DtlsServerV.n);
    }
    advance_ms(PROTOCORE_DTLS_PTO_MAX_MS + 1000);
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
    sha256.begin(t);
    sha256.take(t, ch, ch_len);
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

    embed_u8 ch[256];
    embed_word ch_len = build_client_hello(ch, client_pub);
    embed_u8 *tr;
    tr = tw_tr;
    sha256.begin(tr);
    sha256.take(tr, ch, ch_len);

    embed_u8 rec[320];
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 0, 0);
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

    embed_u8 h_sfin[32];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h_sfin, .at = sha256.finish(tr), .size = (embed_word)IDEMIP_SHA256_LEN);
    Tls13KsV.bind.ks = &st->cks;
    Tls13KsV.step.ch_sfin_hash = h_sfin;
    Tls13Ks.master(EMBED_NULL);
    DtlsRecord.keys_derive(dtls_record_work, &st->cli_app_write, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           st->cks.s + TLS13_KS_CLIENT_AP);
    DtlsRecord.keys_derive(dtls_record_work, &st->cli_app_read, DTLS_CIPHER_AES_128_GCM_SHA256, 3,
                           st->cks.s + TLS13_KS_SERVER_AP);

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
        DtlsHandshake.frag_build(dtls_handshake_work, cfin[0], 1, (embed_u32)(cfin_len - 4), 0, cfin + 4,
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
    embed_u8 ch_rec[320];
    embed_word ch_rl = plain_hs_record(ch_rec, EMBED_SIZEOF(ch_rec), ch, ch_len, 0, 1);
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

    embed_word rl0 = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 0, 1);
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
    embed_u8 rec[320];
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 0, 0);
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
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, ch_len, 0, 0);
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
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls2;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(10, DtlsServerV.value);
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
        -1, feed_epoch2_msg(&g_dtls, &sa, 0, 1, shortfin, EMBED_SIZEOF(shortfin), out, EMBED_SIZEOF(out)));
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
                          feed_epoch2_msg(&g_dtls2, &sb, 0, 1, badfin, EMBED_SIZEOF(badfin), out, EMBED_SIZEOF(out)));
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
    TEST_ASSERT_EQUAL_INT(-1, feed_epoch2_msg(&g_dtls2, &sc, 0, 1, stray, EMBED_SIZEOF(stray), out, EMBED_SIZEOF(out)));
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
    embed_u8 out[64];

    const embed_u8 malformed[2] = {0x00, 0x10};
    TEST_ASSERT_EQUAL_INT(0,
                          feed_epoch2_ack(&g_dtls, &st, 0, malformed, EMBED_SIZEOF(malformed), out, EMBED_SIZEOF(out)));
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_DTLS_PTO_INITIAL_MS, DtlsServerV.n);

    DtlsRecordNumber one = {0, 0};
    embed_u8 body[2 + 16];
    embed_word dtls_handshake_n = DtlsHandshake.ack_build(dtls_handshake_work, &one, 1, body, EMBED_SIZEOF(body));
    embed_word bl = dtls_handshake_n;
    TEST_ASSERT_TRUE(bl > 0);
    TEST_ASSERT_EQUAL_INT(0, feed_epoch2_ack(&g_dtls, &st, 1, body, bl, out, EMBED_SIZEOF(out)));
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT((int)PROTOCORE_DTLS_PTO_INITIAL_MS, DtlsServerV.n);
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

    DtlsRecordNumber rns[5] = {{0, 0}, {2, 0}, {2, 1}, {2, 2}, {2, 3}};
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
    embed_word ra = plain_hs_record(rec, EMBED_SIZEOF(rec), ch_a, la, 0, 0);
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
    embed_word rb = plain_hs_record(rec, EMBED_SIZEOF(rec), ch_b, lb, 0, 0);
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
        TEST_ASSERT_TRUE(g_dtls.flight_msgs[i].len + PROTOCORE_DTLS_REC_OVERHEAD_MAX <= cfg.pmtu);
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
    TEST_ASSERT_EQUAL_INT(-1, feed_epoch2_msg(&g_dtls, &st, 1, 1, stray, EMBED_SIZEOF(stray), out, EMBED_SIZEOF(out)));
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

void test_timer_stopped_by_done_state(void)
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

    g_dtls.awaiting_reply = EMBED_TRUE;
    advance_ms(PROTOCORE_DTLS_PTO_MAX_MS);
    DtlsServerV.timeout_ms_args.c = &g_dtls;
    DtlsServer.timeout_ms(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(-1, DtlsServerV.n);
    DtlsServerV.on_timeout_args.c = &g_dtls;
    DtlsServerV.on_timeout_args.out = out;
    DtlsServerV.on_timeout_args.out_cap = EMBED_SIZEOF(out);
    DtlsServer.on_timeout(dtls_server_work);
    TEST_ASSERT_EQUAL_INT(0, DtlsServerV.n);
    DtlsServerV.alert_args.c = &g_dtls;
    DtlsServer.alert(dtls_server_work);
    TEST_ASSERT_EQUAL_UINT8(0, DtlsServerV.value);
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

    g_dtls.ep3_ready = EMBED_FALSE;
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
    embed_word rl = plain_hs_record(rec, EMBED_SIZEOF(rec), ch, chl, 0, 0);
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

    embed_u8 ch_frag[300];
    embed_word dtls_handshake_n =
        DtlsHandshake.frag_build(dtls_handshake_work, ch[0], 0, (embed_u32)(ch_len - 4), 0, ch + 4,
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
                                 embed_word length, embed_u8 *out, embed_word out_cap)
{
    embed_u8 record[400];
    DtlsServerV.init_args.c = conn;
    DtlsServerV.init_args.cfg = cfg;
    DtlsServerV.init_args.peer_addr = EMBED_NULL;
    DtlsServerV.init_args.peer_addr_len = 0;
    DtlsServer.init(dtls_server_work);
    const embed_word record_length = plain_hs_record(record, EMBED_SIZEOF(record), message, length, 0, 0);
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
            const embed_word length = build_client_hello_ex(
                hello, client_pub, EMBED_TRUE, EMBED_NULL, 0, with_id != 0u ? CID : EMBED_NULL,
                with_id != 0u ? EMBED_SIZEOF(CID) : 0u, EMBED_FALSE, TLS_GROUP_X25519, TLS_SIG_ED25519);
            const int result = message_to_new_server(&g_dtls, &cfg, hello, length, out, EMBED_SIZEOF(out));
            if (result < 0)
            {
                assert_alert(&g_dtls, 80);
                TEST_ASSERT_EQUAL_UINT(0u, works); // when one path has the room, each larger one has it too
                continue;
            }
            works++;
            for (embed_u8 at = 0u; at < g_dtls.flight_count; at++)
            {
                TEST_ASSERT_TRUE(g_dtls.flight_msgs[at].len <= PROTOCORE_DTLS_HS_HDR_LEN + body);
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
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, length, out, EMBED_SIZEOF(out)));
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
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, SHORT, EMBED_SIZEOF(SHORT), out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 50);

    embed_word length = build_client_hello(hello, client_pub);
    TEST_ASSERT_EQUAL_HEX8(0x13, hello[42]);
    hello[43] = 0x02; // TLS_AES_256_GCM_SHA384 alone
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, length, out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 40);

    // The list of the certificate types is at the end of this ClientHello: X.509 and RawPublicKey.
    length = build_client_hello_ex(hello, client_pub, EMBED_TRUE, EMBED_NULL, 0, EMBED_NULL, 0, EMBED_TRUE,
                                   TLS_GROUP_X25519, TLS_SIG_ED25519);
    TEST_ASSERT_EQUAL_HEX8(0x00, hello[length - 2u]);
    TEST_ASSERT_EQUAL_HEX8(0x02, hello[length - 1u]);
    hello[length - 2u] = 0x02; // RawPublicKey alone
    TEST_ASSERT_TRUE(message_to_new_server(&g_dtls, &cfg, hello, length, out, EMBED_SIZEOF(out)) > 0);
    hello[length - 2u] = 0x01; // OpenPGP alone
    hello[length - 1u] = 0x01;
    TEST_ASSERT_EQUAL_INT(-1, message_to_new_server(&g_dtls, &cfg, hello, length, out, EMBED_SIZEOF(out)));
    assert_alert(&g_dtls, 43);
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
        DtlsRecord.protect(dtls_record_work, &g_dtls.ep3_cli, 0, PROTOCORE_DTLS_CT_APPLICATION_DATA, PAYLOAD,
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
    TEST_ASSERT_TRUE(DtlsRecord.unprotect(dtls_record_work, &g_dtls.ep3_srv, 1, record, (embed_word)DtlsServerV.n,
                                          plain, EMBED_SIZEOF(plain), &info, CLIENT_ID, EMBED_SIZEOF(CLIENT_ID)));
    TEST_ASSERT_EQUAL_MEMORY(PAYLOAD, plain, EMBED_SIZEOF(PAYLOAD));
}
