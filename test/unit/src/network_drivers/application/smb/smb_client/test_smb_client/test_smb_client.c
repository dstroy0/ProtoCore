// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/ntlm/ntlm.h"
#include "network_drivers/application/smb/ntlmssp/ntlmssp.h"
#include "network_drivers/application/smb/smb2/smb2.h"
#include "network_drivers/application/smb/smb_client/smb_client.h"
#include "network_drivers/application/smb/spnego/spnego.h"
#include "numeros_scribo/numeros_scribo.h"
#include "server/core/worker/worker.h" // protocore_secure_guard: the pool of the KDF and of each AEAD
#include "src/md5.h"

#include <unity.h>

static embed_u8 smb2_work[16]; // the borrow an entry takes; Smb2 never reads it

static embed_u8 ntlm_work[16]; // the borrow an entry takes; Ntlm never reads it

static embed_u8 spnego_work[16]; // the borrow an entry takes; Spnego never reads it

static embed_u8 tw[4096];

void setUp()
{
}
void tearDown()
{
}

static void w16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)v;
    p[1] = (embed_u8)(v >> 8);
}
static void w32(embed_u8 *p, embed_u32 v)
{
    for (int i = 0; i < 4; i++)
    {
        p[i] = (embed_u8)(v >> (8 * i));
    }
}
static void w64(embed_u8 *p, embed_u64 v)
{
    w32(p, (embed_u32)v);
    w32(p + 4, (embed_u32)(v >> 32));
}
static embed_u16 rd16(const embed_u8 *p)
{
    return (embed_u16)(p[0] | (p[1] << 8));
}
static embed_u32 rd32(const embed_u8 *p)
{
    return (embed_u32)p[0] | ((embed_u32)p[1] << 8) | ((embed_u32)p[2] << 16) | ((embed_u32)p[3] << 24);
}
static embed_u64 rd64(const embed_u8 *p)
{
    return (embed_u64)rd32(p) | ((embed_u64)rd32(p + 4) << 32);
}

static embed_word protocore_ntlmssp_challenge(embed_u8 *m, const embed_u8 sc[8])
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (m), .val = (embed_u8)(0), .bytes = (64));
    const embed_u8 sig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m), .src = (sig), .bytes = (8));
    w32(m + 8, 2);
    w32(m + 20, NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_TARGET_INFO);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m + 24), .src = (sc), .bytes = (8));

    embed_u8 *ti = m + 48;
    w16(ti + 0, 7);
    w16(ti + 2, 8);
    w64(ti + 4, 0x01D000000000ULL);
    w16(ti + 12, 0);
    w16(ti + 14, 0);
    embed_u16 ti_len = 16;
    w16(m + 40, ti_len);
    w16(m + 42, ti_len);
    w32(m + 44, 48);
    return 48 + ti_len;
}

static embed_word protocore_ntlmssp_challenge_ti(embed_u8 *m, const embed_u8 sc[8], const embed_u8 *ti,
                                                 embed_word ti_len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (m), .val = (embed_u8)(0), .bytes = (48));
    const embed_u8 sig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m), .src = (sig), .bytes = (8));
    w32(m + 8, 2);
    w32(m + 20, NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_TARGET_INFO);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m + 24), .src = (sc), .bytes = (8));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m + 48), .src = (ti), .bytes = (ti_len));
    w16(m + 40, (embed_u16)ti_len);
    w16(m + 42, (embed_u16)ti_len);
    w32(m + 44, 48);
    return 48 + ti_len;
}

enum MockFault
{
    FAULT_NONE = 0,
    FAULT_DROP,
    FAULT_BAD_HEADER,
    FAULT_BAD_BODY,
    FAULT_BAD_CONTEXT, // the offset of the negotiate contexts is past the message
    FAULT_BAD_HASH,    // the server names a hash that the client did not offer
    FAULT_NO_SIGNATURE,
};

enum SsSecBufMode
{
    SSBUF_NORMAL = 0,
    SSBUF_EMPTY,
    SSBUF_RAW_JUNK,
    SSBUF_SPNEGO_JUNK
};

typedef struct
{
    embed_u8 rx[8192];
    embed_word rx_len, rx_pos;
    int ss_round;
    embed_u64 session_id;
    embed_u32 tree_id;
    embed_u8 file_id[16];
    embed_u64 file_size;
    embed_u32 auth_status;
    embed_u32 tc_status;
    embed_u32 create_status;
    embed_bool cut_after_negotiate;
    int req_count;
    embed_u8 file_data[8192];
    embed_word file_data_len;
    embed_u32 ss1_status;
    int fault_at_req;
    int fault_kind;
    int ss1_secbuf_mode;
    const embed_u8 *chal_ti;
    embed_word chal_ti_len;

    embed_bool require_signing;
    embed_bool signing;
    embed_u8 sign_key[16];
    int bad_req_sigs;
    embed_bool corrupt_read_sig;
    const SmbConfig *creds;

    embed_bool require_311;
    Smb2SignAlgo sign_algo;
    SmbPreauth preauth;

    embed_bool require_encrypt;

    embed_bool encrypt_share_only;
    // A 3.1.1 server can name a cipher and require none.
    embed_bool cipher_offered;
    // A 3.1.1 server can take messages with no signature.
    embed_bool signing_optional;
    // The dialect of a server below 3.1.1, or 0 for 2.1.
    embed_u16 dialect;
    // The flags of the last SESSION_SETUP response, and those of the TREE_CONNECT response.
    embed_u16 session_flags;
    embed_u32 share_flags;
    // This request gets pending_count answers with STATUS_PENDING first.
    int pending_at_req;
    int pending_count;
    // The ciphers of the NEGOTIATE request, in its order.
    embed_u16 offer[4];
    // After this request, the mock takes the secure pool down to hold_room octets.
    int hold_at_req;
    embed_word hold_room;
    void *hold;
    embed_u16 cipher;
    embed_bool enc_keys;
    embed_u8 enc_c2s[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 enc_s2c[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u64 enc_nonce;
} Mock;

static void append_frame(Mock *m, const embed_u8 *resp, embed_word rlen)
{
    embed_word smb2_n = Smb2.transport_frame(smb2_work, m->rx + m->rx_len, EMBED_SIZEOF(m->rx) - m->rx_len, resp, rlen);
    m->rx_len += smb2_n;
}

static embed_bool mock_derive_key(const embed_u8 *msg, embed_word mlen, const SmbConfig *cfg, embed_u8 key[16])
{
    if (mlen < 88)
    {
        return EMBED_FALSE;
    }
    embed_u16 sec_off = rd16(msg + 76);
    embed_u16 sec_len = rd16(msg + 78);
    if ((embed_word)sec_off + sec_len > mlen)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *auth = EMBED_NULL;
    embed_word auth_len = 0;
    embed_bool spnego_ok = Spnego.parse_response(spnego_work, msg + sec_off, sec_len, &auth, &auth_len);
    if (!spnego_ok || auth_len < 28)
    {
        return EMBED_FALSE;
    }
    embed_u16 nt_len = rd16(auth + 20);
    embed_u32 nt_off = rd32(auth + 24);
    if (nt_len < 16 || (embed_word)nt_off + 16 > auth_len)
    {
        return EMBED_FALSE;
    }
    embed_u8 nt_hash[16];
    embed_u8 owf[16];
    Ntlm.nt_hash(ntlm_work, cfg->pass, nt_hash);
    embed_bool ntlm_ok = Ntlm.ntowfv2(ntlm_work, nt_hash, cfg->user, cfg->domain ? cfg->domain : "", owf);
    if (!ntlm_ok)
    {
        return EMBED_FALSE;
    }
    md5.hmac_begin(tw, owf, IDEMIP_MD5_LEN);
    md5.take(tw, auth + nt_off, IDEMIP_MD5_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = key, .at = md5.hmac_finish(tw), .size = (embed_word)IDEMIP_MD5_LEN);
    return EMBED_TRUE;
}

static void mock_sign(const Mock *m, embed_u8 *msg, embed_word len)
{
    if (m->sign_algo == SMB2_SIGN_ALGO_AES_CMAC)
    {
        Smb2.sign_cmac(smb2_work, tw, m->sign_key, msg, len);
    }
    else
    {
        Smb2.sign(smb2_work, tw, m->sign_key, msg, len);
    }
}
static embed_bool mock_verify(const Mock *m, embed_u8 *msg, embed_word len)
{
    if (m->sign_algo == SMB2_SIGN_ALGO_AES_CMAC)
    {
        embed_bool smb2_ok = Smb2.verify_cmac(smb2_work, tw, m->sign_key, msg, len);
        return smb2_ok;
    }
    embed_bool smb2_ok = Smb2.verify(smb2_work, tw, m->sign_key, msg, len);
    return smb2_ok;
}

static embed_word build_neg_resp_311(embed_u8 *resp, embed_u64 msg_id, embed_bool offer_encrypt, embed_u16 cipher)
{
    Smb2.build_header(smb2_work, resp, PROTOCORE_SMB_BUF + 128, SMB2_NEGOTIATE, 1, msg_id, 0, 0);
    embed_u8 *b = resp + 64;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (b), .val = (embed_u8)(0), .bytes = (64));
    w16(b + 0, 65);
    w16(b + 2, SMB2_NEGOTIATE_SIGNING_REQUIRED);
    w16(b + 4, (embed_u16)SMB2_DIALECT_0311);
    w16(b + 6, offer_encrypt ? 3 : 2);
    w16(b + 56, 0);
    w16(b + 58, 0);
    const embed_u32 ctx = 128;
    w32(b + 60, ctx);

    embed_u8 *c = resp + ctx;
    w16(c + 0, SMB2_PREAUTH_INTEGRITY_CAPABILITIES);
    w16(c + 2, 6 + 32);
    w16(c + 8, 1);
    w16(c + 10, 32);
    w16(c + 12, SMB2_PREAUTH_INTEGRITY_SHA512);
    for (int i = 0; i < 32; i++)
    {
        c[14 + i] = (embed_u8)(0x40 + i);
    }

    embed_u8 *c2 = c + 48;
    w16(c2 + 0, SMB2_SIGNING_CAPABILITIES);
    w16(c2 + 2, 4);
    w16(c2 + 8, 1);
    w16(c2 + 10, SMB2_SIGNING_AES_CMAC);
    if (!offer_encrypt)
    {
        return ctx + 48 + 12;
    }

    embed_u8 *c3 = c2 + 16;
    w16(c3 + 0, SMB2_ENCRYPTION_CAPABILITIES);
    w16(c3 + 2, 4);
    w16(c3 + 8, 1);
    w16(c3 + 10, cipher);
    return ctx + 48 + 16 + 12;
}

// The largest borrow that the secure pool can give now.
static embed_word secure_room(void)
{
    embed_word lo = 0u;
    embed_word hi = protocore_secure_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_secure_guard()->temporary_buf_alloc(mid, protocore_secure_owner());
        protocore_secure_guard()->buf_release(p, protocore_secure_owner());
        if (p != EMBED_NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// Give one response to the client, in a TRANSFORM_HEADER when the request came in one.
static void mock_give(Mock *m, const embed_u8 *resp, embed_word rlen, embed_bool encrypted, embed_bool corrupt)
{
    if (!encrypted)
    {
        append_frame(m, resp, rlen);
        return;
    }
    embed_u8 enc[PROTOCORE_SMB_BUF + 128];
    embed_u8 nonce[PROTOCORE_SMB2_NONCE_FIELD_LEN] = {0};
    embed_u64 ctr = m->enc_nonce++;
    for (int i = 0; i < 8; i++)
    {
        nonce[i] = (embed_u8)(ctr >> (8 * i));
    }
    embed_word el =
        Smb2.encrypt(smb2_work, m->cipher, m->enc_s2c, nonce, m->session_id, resp, rlen, enc, EMBED_SIZEOF(enc));
    if (corrupt)
    {
        enc[PROTOCORE_SMB2_TRANSFORM_HDR_LEN + 2] ^= 0xFF;
    }
    append_frame(m, enc, el);
}

// MS-SMB2 sec 3.3.4.2: the answer that the operation takes more time. It has no signature here.
static void mock_give_pending(Mock *m, embed_u16 command, embed_u64 message_id, embed_bool encrypted)
{
    embed_u8 wait[64 + 9] = {0};
    Smb2.build_header(smb2_work, wait, EMBED_SIZEOF(wait), (Smb2Command)command, 1, message_id, 0, m->session_id);
    w32(wait + 8, PROTOCORE_SMB2_STATUS_PENDING);
    wait[16] |= 0x03; // a response, with an AsyncId
    w16(wait + 64, 9);
    mock_give(m, wait, EMBED_SIZEOF(wait), encrypted, EMBED_FALSE);
}

static int mock_send(void *c, const embed_u8 *d, embed_word n)
{
    Mock *m = (Mock *)c;
    m->req_count++;
    const embed_u8 *msg = d + 4;
    embed_word mlen = n - 4;

    // A request in a TRANSFORM_HEADER opens first (MS-SMB2 sec 2.2.41)
    embed_u8 plain[PROTOCORE_SMB_BUF];
    embed_bool req_enc = EMBED_FALSE;
    if (m->enc_keys && mlen >= PROTOCORE_SMB2_TRANSFORM_HDR_LEN && msg[0] == 0xFD && msg[1] == 'S' && msg[2] == 'M' &&
        msg[3] == 'B')
    {
        embed_word smb2_n = Smb2.decrypt(smb2_work, m->cipher, m->enc_c2s, msg, mlen, plain, EMBED_SIZEOF(plain));
        embed_word pl = smb2_n;
        if (pl == 0)
        {
            return -1;
        }
        msg = plain;
        mlen = pl;
        req_enc = EMBED_TRUE;
    }
    Smb2Header h;
    embed_bool smb2_ok = Smb2.parse_header(smb2_work, msg, mlen, &h);
    if (!smb2_ok)
    {
        return -1;
    }

    // The hash of the handshake takes each request of it
    if (m->require_311)
    {
        if (h.command == SMB2_NEGOTIATE)
        {
            Smb2.preauth_init(smb2_work, &m->preauth);
        }
        if (h.command == SMB2_NEGOTIATE || h.command == SMB2_SESSION_SETUP)
        {
            Smb2.preauth_update(smb2_work, tw, &m->preauth, msg, mlen);
        }
    }

    // A request in the clear must have a good signature
    if (m->signing && !req_enc)
    {
        embed_u8 vbuf[PROTOCORE_SMB_BUF];
        if (mlen <= EMBED_SIZEOF(vbuf))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (vbuf), .src = (msg), .bytes = (mlen));
            if (!(vbuf[16] & SMB2_FLAGS_SIGNED) || !mock_verify(m, vbuf, mlen))
            {
                m->bad_req_sigs++;
            }
        }
    }

    // The answer to each command
    embed_u8 resp[PROTOCORE_SMB_BUF + 128];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (resp), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(resp)));
    embed_word rlen = 0;
    embed_u8 *b = resp + 64;
    switch (h.command)
    {
    case SMB2_NEGOTIATE:
        if (m->require_311)
        {
            for (int i = 0; i < 4; i++)
            {
                m->offer[i] = rd16(msg + mlen - 8u + 2u * (embed_word)i);
            }
            if (m->cipher == 0)
            {
                m->cipher = SMB2_ENCRYPTION_AES128_GCM;
            }
            rlen = build_neg_resp_311(resp, h.message_id,
                                      m->require_encrypt || m->encrypt_share_only || m->cipher_offered, m->cipher);
            if (m->signing_optional)
            {
                w16(b + 2, SMB2_NEGOTIATE_SIGNING_ENABLED);
            }
            break;
        }
        Smb2.build_header(smb2_work, resp, EMBED_SIZEOF(resp), SMB2_NEGOTIATE, 1, h.message_id, 0, 0);
        w16(b + 0, 65);
        if (m->require_signing)
        {
            w16(b + 2, SMB2_NEGOTIATE_SIGNING_REQUIRED);
        }
        w16(b + 4, m->dialect ? m->dialect : (embed_u16)SMB2_DIALECT_0210);
        rlen = 128;
        break;
    case SMB2_SESSION_SETUP: {
        Smb2.build_header(smb2_work, resp, EMBED_SIZEOF(resp), SMB2_SESSION_SETUP, 1, h.message_id, 0, m->session_id);
        w16(b + 0, 9);
        if (m->ss_round++ == 0)
        {
            w32(resp + 8, m->ss1_status);
            if (m->ss1_secbuf_mode == SSBUF_EMPTY)
            {
                w16(b + 4, 0);
                w16(b + 6, 0);
                rlen = 72;
            }
            else
            {
                embed_u8 chal[1024];
                embed_u8 sctok[1200];
                const embed_u8 sc[8] = {1, 2, 3, 4, 5, 6, 7, 8};
                embed_word sc_n = 0;
                if (m->ss1_secbuf_mode == SSBUF_RAW_JUNK)
                {
                    EMBED_CALL(memor.set, MemoriaCfg, .dst = (sctok), .val = (embed_u8)(0x77), .bytes = (16));
                    sc_n = 16;
                }
                else if (m->ss1_secbuf_mode == SSBUF_SPNEGO_JUNK)
                {
                    embed_u8 junk[16];
                    EMBED_CALL(memor.set, MemoriaCfg, .dst = (junk), .val = (embed_u8)(0x55),
                               .bytes = (EMBED_SIZEOF(junk)));
                    embed_word spnego_n =
                        Spnego.wrap_authenticate(spnego_work, junk, EMBED_SIZEOF(junk), sctok, EMBED_SIZEOF(sctok));
                    sc_n = spnego_n;
                }
                else
                {
                    embed_word chal_n = m->chal_ti
                                            ? protocore_ntlmssp_challenge_ti(chal, sc, m->chal_ti, m->chal_ti_len)
                                            : protocore_ntlmssp_challenge(chal, sc);
                    embed_word spnego_n =
                        Spnego.wrap_authenticate(spnego_work, chal, chal_n, sctok, EMBED_SIZEOF(sctok));
                    sc_n = spnego_n;
                }
                w16(b + 4, 72);
                w16(b + 6, (embed_u16)sc_n);
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp + 72), .src = (sctok), .bytes = (sc_n));
                rlen = 72 + sc_n;
            }
        }
        else
        {

            // The keys of the session, for the dialect of the server
            embed_u8 base_key[16];
            if (m->creds && mock_derive_key(msg, mlen, m->creds, base_key))
            {
                if (m->require_311)
                {
                    Smb2.derive_signing_key(smb2_work, base_key, (embed_u16)SMB2_DIALECT_0311, m->preauth.hash,
                                            m->sign_key);
                    m->sign_algo = SMB2_SIGN_ALGO_AES_CMAC;
                    m->signing = EMBED_TRUE;
                    if (m->require_encrypt || m->encrypt_share_only || m->cipher_offered)
                    {

                        Smb2.derive_encryption_keys(smb2_work, base_key, (embed_u16)SMB2_DIALECT_0311, m->preauth.hash,
                                                    protocore_smb2_cipher_key_len(m->cipher), m->enc_c2s, m->enc_s2c);
                        m->enc_keys = EMBED_TRUE;
                        if (m->require_encrypt)
                        {
                            w16(b + 2, SMB2_SESSION_FLAG_ENCRYPT_DATA);
                        }
                    }
                }
                else if (m->dialect == (embed_u16)SMB2_DIALECT_0300)
                {
                    Smb2.derive_signing_key(smb2_work, base_key, m->dialect, EMBED_NULL, m->sign_key);
                    m->sign_algo = SMB2_SIGN_ALGO_AES_CMAC;
                    m->signing = m->require_signing;
                }
                else if (m->require_signing)
                {
                    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m->sign_key), .src = (base_key), .bytes = (16));
                    m->signing = EMBED_TRUE;
                }
            }
            w16(b + 2, (embed_u16)(rd16(b + 2) | m->session_flags));
            w32(resp + 8, m->auth_status);
            rlen = 72;
        }
        break;
    }
    case SMB2_TREE_CONNECT:
        Smb2.build_header(smb2_work, resp, EMBED_SIZEOF(resp), SMB2_TREE_CONNECT, 1, h.message_id, m->tree_id,
                          m->session_id);

        if (m->encrypt_share_only && !req_enc)
        {
            w32(resp + 8, 0xC0000022u);
        }
        else
        {
            w32(resp + 8, m->tc_status);
        }
        w16(b + 0, 16);
        b[2] = SMB2_SHARE_TYPE_DISK;
        w32(b + 4, m->share_flags);
        rlen = 64 + 16;
        break;
    case SMB2_CREATE:
        Smb2.build_header(smb2_work, resp, EMBED_SIZEOF(resp), SMB2_CREATE, 1, h.message_id, m->tree_id, m->session_id);
        w32(resp + 8, m->create_status);
        w16(b + 0, 89);
        w32(b + 4, 1);
        w64(b + 48, m->file_size);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (b + 64), .src = (m->file_id), .bytes = (16));
        rlen = 64 + 88;
        break;
    case SMB2_READ: {
        const embed_u8 *rq = msg + 64;
        embed_u32 length = rd32(rq + 4);
        embed_u64 off = rd64(rq + 8);
        Smb2.build_header(smb2_work, resp, EMBED_SIZEOF(resp), SMB2_READ, 1, h.message_id, m->tree_id, m->session_id);
        if (off >= m->file_data_len)
        {
            w32(resp + 8, SMB2_STATUS_END_OF_FILE);
            w16(b + 0, 17);
            rlen = 64 + 16;
        }
        else
        {
            embed_u32 avail = (embed_u32)(m->file_data_len - off);
            embed_u32 n2 = length < avail ? length : avail;
            w16(b + 0, 17);
            b[2] = 80;
            w32(b + 4, n2);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (resp + 80), .src = (m->file_data + off), .bytes = (n2));
            rlen = 80 + n2;
        }
        break;
    }
    case SMB2_WRITE: {
        const embed_u8 *wq = msg + 64;
        embed_u16 data_off = rd16(wq + 2);
        embed_u32 length = rd32(wq + 4);
        embed_u64 off = rd64(wq + 8);
        if (off + length <= EMBED_SIZEOF(m->file_data))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (m->file_data + off), .src = (msg + data_off), .bytes = (length));
            if (off + length > m->file_data_len)
            {
                m->file_data_len = (embed_word)(off + length);
            }
        }
        Smb2.build_header(smb2_work, resp, EMBED_SIZEOF(resp), SMB2_WRITE, 1, h.message_id, m->tree_id, m->session_id);
        w16(b + 0, 17);
        w32(b + 4, length);
        rlen = 64 + 16;
        break;
    }
    case SMB2_CLOSE:
        Smb2.build_header(smb2_work, resp, EMBED_SIZEOF(resp), SMB2_CLOSE, 1, h.message_id, m->tree_id, m->session_id);
        w16(b + 0, 60);
        rlen = 64 + 60;
        break;
    default:
        return -1;
    }
    resp[16] |= 0x01;
    embed_bool drop = m->cut_after_negotiate && h.command != SMB2_NEGOTIATE;
    if (m->fault_at_req == m->req_count)
    {
        if (m->fault_kind == FAULT_DROP)
        {
            drop = EMBED_TRUE;
        }
        else if (m->fault_kind == FAULT_BAD_HEADER)
        {
            resp[0] = 0x00;
        }
        else if (m->fault_kind == FAULT_BAD_BODY)
        {
            w16(resp + 64, 0xFFFF);
        }
        else if (m->fault_kind == FAULT_BAD_CONTEXT)
        {
            w32(resp + 64 + 60, 4000);
        }
        else if (m->fault_kind == FAULT_BAD_HASH)
        {
            w16(resp + 128 + 12, 0x0002);
        }
    }

    // The hash of the handshake takes the answers too
    if (m->require_311 && (h.command == SMB2_NEGOTIATE || (h.command == SMB2_SESSION_SETUP && m->ss_round == 1)))
    {
        Smb2.preauth_update(smb2_work, tw, &m->preauth, resp, rlen);
    }

    // An answer in the clear gets its signature, and a fault can make it bad
    if (m->signing && !req_enc)
    {
        mock_sign(m, resp, rlen);
        if (m->corrupt_read_sig && h.command == SMB2_READ)
        {
            resp[48] ^= 0xFF;
        }
        if (m->fault_at_req == m->req_count && m->fault_kind == FAULT_NO_SIGNATURE)
        {
            resp[16] = (embed_u8)(resp[16] & ~SMB2_FLAGS_SIGNED);
            EMBED_CALL(memor.set, MemoriaCfg, .dst = resp + 48, .val = 0, .bytes = 16);
        }
    }
    for (int i = 0; m->pending_at_req == m->req_count && i < m->pending_count; i++)
    {
        mock_give_pending(m, (embed_u16)h.command, h.message_id, req_enc);
    }
    if (!drop)
    {
        mock_give(m, resp, rlen, req_enc, (embed_bool)(m->corrupt_read_sig && h.command == SMB2_READ));
    }
    if (m->hold_at_req == m->req_count)
    {
        m->hold = protocore_secure_guard()->temporary_buf_alloc(secure_room() - m->hold_room, protocore_secure_owner());
    }
    return (int)n;
}

static int mock_recv(void *c, embed_u8 *buf, embed_word cap)
{
    Mock *m = (Mock *)c;
    if (m->rx_pos >= m->rx_len)
    {
        return 0;
    }
    embed_word avail = m->rx_len - m->rx_pos;
    embed_word take = avail < cap ? avail : cap;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (m->rx + m->rx_pos), .bytes = (take));
    m->rx_pos += take;
    return (int)take;
}

static Mock make_mock()
{
    Mock m;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(m)));
    m.session_id = 0x1122334455667788ULL;
    m.tree_id = 0x00A1;
    for (int i = 0; i < 16; i++)
    {
        m.file_id[i] = (embed_u8)(0xE0 + i);
    }
    m.file_size = 4096;
    m.auth_status = SMB2_STATUS_SUCCESS;
    m.tc_status = SMB2_STATUS_SUCCESS;
    m.create_status = SMB2_STATUS_SUCCESS;
    m.ss1_status = SMB2_STATUS_MORE_PROCESSING_REQUIRED;
    return m;
}

static SmbConfig make_cfg()
{
    SmbConfig c;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(c)));
    c.user = "operator";
    c.pass = "secretpassword";
    c.domain = "SHOP";
    c.workstation = "ESP32";
    c.share = "\\\\nc01\\programs";
    c.path = "A.NC";
    c.desired_access = SMB2_FILE_GENERIC_READ;
    c.disposition = SMB2_FILE_OPEN;
    return c;
}

void test_open_close_success()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));

    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_HEX64(m.session_id, h.session_id);
    TEST_ASSERT_EQUAL_HEX32(m.tree_id, h.tree_id);
    TEST_ASSERT_EQUAL_MEMORY(m.file_id, h.file_id, 16);
    TEST_ASSERT_EQUAL_HEX64(4096, h.file_size);
    TEST_ASSERT_EQUAL_UINT64(5, h.next_message_id);

    TEST_ASSERT_EQUAL_INT(5, m.req_count);

    SmbResult smb_client_value2 = SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value2);
    TEST_ASSERT_EQUAL_UINT64(6, h.next_message_id);
    TEST_ASSERT_EQUAL_INT(6, m.req_count);
}

void test_auth_failure()
{
    Mock m = make_mock();
    m.auth_status = 0xC000006D;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_AUTH, smb_client_value);
}

void test_bad_share()
{
    Mock m = make_mock();
    m.tc_status = 0xC00000CC;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_create_not_found()
{
    Mock m = make_mock();
    m.create_status = 0xC0000034;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_io_error()
{
    Mock m = make_mock();
    m.cut_after_negotiate = EMBED_TRUE;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_arg_validation()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    cfg.user = EMBED_NULL;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value);
    cfg = make_cfg();
    cfg.path = EMBED_NULL;
    SmbResult smb_client_value2 = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value2);
}

// Each text of the SmbConfig is UTF-8. Another text gives SMB_ERR_ARG, and no message goes out.
void test_a_text_that_is_not_utf8_is_refused(void)
{
    static const char BAD[] = "caf\xE9"; // Latin-1
    for (embed_word row = 0u; row < 6u; row++)
    {
        Mock m = make_mock();
        SmbConfig cfg = make_cfg();
        const char **const texts[6] = {&cfg.user, &cfg.pass, &cfg.domain, &cfg.workstation, &cfg.share, &cfg.path};
        SmbHandle h;
        *texts[row] = BAD;
        TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG,
                              SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m));
        TEST_ASSERT_EQUAL_INT(0, m.req_count);
    }
}

static SmbResult open_ok(Mock *m, SmbConfig *cfg, SmbHandle *h)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), cfg, h, mock_send, mock_recv, m);
    return smb_client_value;
}

void test_read_file()
{
    Mock m = make_mock();
    for (int i = 0; i < 2000; i++)
    {
        m.file_data[i] = (embed_u8)(i * 31 + 7);
    }
    m.file_data_len = 2000;
    m.file_size = 2000;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, open_ok(&m, &cfg, &h));

    embed_u8 buf[2048];
    embed_word got = 0;
    SmbResult smb_client_value =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, 2000, &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_UINT32(2000, got);
    TEST_ASSERT_EQUAL_MEMORY(m.file_data, buf, 2000);
}

void test_read_past_eof()
{
    Mock m = make_mock();
    for (int i = 0; i < 100; i++)
    {
        m.file_data[i] = (embed_u8)i;
    }
    m.file_data_len = 100;
    m.file_size = 100;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, open_ok(&m, &cfg, &h));

    embed_u8 buf[512];
    embed_word got = 999;
    SmbResult smb_client_value =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_UINT32(100, got);
    TEST_ASSERT_EQUAL_MEMORY(m.file_data, buf, 100);
}

void test_write_file()
{
    Mock m = make_mock();
    m.file_data_len = 0;
    m.file_size = 0;
    SmbConfig cfg = make_cfg();
    cfg.desired_access = SMB2_FILE_GENERIC_WRITE;
    cfg.disposition = SMB2_FILE_OVERWRITE_IF;
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, open_ok(&m, &cfg, &h));

    embed_u8 data[2000];
    for (int i = 0; i < 2000; i++)
    {
        data[i] = (embed_u8)(i * 13 + 3);
    }
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_UINT32(2000, wrote);
    TEST_ASSERT_EQUAL_size_t(2000, m.file_data_len);
    TEST_ASSERT_EQUAL_MEMORY(data, m.file_data, 2000);
    TEST_ASSERT_EQUAL_HEX64(2000, h.file_size);
}

void test_write_then_read_roundtrip()
{
    Mock m = make_mock();
    m.file_data_len = 0;
    m.file_size = 0;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, open_ok(&m, &cfg, &h));

    embed_u8 data[1500];
    for (int i = 0; i < 1500; i++)
    {
        data[i] = (embed_u8)(i ^ 0x5A);
    }
    embed_word wrote = 0, got = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    embed_u8 back[1500];
    SmbResult smb_client_value2 = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, back, EMBED_SIZEOF(back), &got,
                                                     mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value2);
    TEST_ASSERT_EQUAL_UINT32(1500, got);
    TEST_ASSERT_EQUAL_MEMORY(data, back, 1500);
}

void test_negotiate_malformed()
{
    Mock m = make_mock();
    m.fault_at_req = 1;
    m.fault_kind = FAULT_BAD_BODY;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_negotiate_dropped()
{
    Mock m = make_mock();
    m.fault_at_req = 1;
    m.fault_kind = FAULT_DROP;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_session1_bad_header()
{
    Mock m = make_mock();
    m.fault_at_req = 2;
    m.fault_kind = FAULT_BAD_HEADER;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_AUTH, smb_client_value);
}

void test_session1_wrong_status()
{
    Mock m = make_mock();
    m.ss1_status = SMB2_STATUS_SUCCESS;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_AUTH, smb_client_value);
}

void test_session1_bad_body()
{
    Mock m = make_mock();
    m.fault_at_req = 2;
    m.fault_kind = FAULT_BAD_BODY;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_session1_no_secbuf()
{
    Mock m = make_mock();
    m.ss1_secbuf_mode = SSBUF_EMPTY;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_session1_bad_spnego()
{
    Mock m = make_mock();
    m.ss1_secbuf_mode = SSBUF_RAW_JUNK;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_session1_bad_ntlmssp()
{
    Mock m = make_mock();
    m.ss1_secbuf_mode = SSBUF_SPNEGO_JUNK;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_session2_dropped()
{
    Mock m = make_mock();
    m.fault_at_req = 3;
    m.fault_kind = FAULT_DROP;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_session2_bad_header()
{
    Mock m = make_mock();
    m.fault_at_req = 3;
    m.fault_kind = FAULT_BAD_HEADER;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_tree_dropped()
{
    Mock m = make_mock();
    m.fault_at_req = 4;
    m.fault_kind = FAULT_DROP;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_tree_bad_body()
{
    Mock m = make_mock();
    m.fault_at_req = 4;
    m.fault_kind = FAULT_BAD_BODY;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_create_dropped()
{
    Mock m = make_mock();
    m.fault_at_req = 5;
    m.fault_kind = FAULT_DROP;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_create_bad_body()
{
    Mock m = make_mock();
    m.fault_at_req = 5;
    m.fault_kind = FAULT_BAD_BODY;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_long_share_overflow()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    char share[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (share), .val = (embed_u8)('S'), .bytes = (EMBED_SIZEOF(share) - 1));
    share[EMBED_SIZEOF(share) - 1] = 0;
    cfg.share = share;
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_long_path_overflow()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    char path[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (path), .val = (embed_u8)('P'), .bytes = (EMBED_SIZEOF(path) - 1));
    path[EMBED_SIZEOF(path) - 1] = 0;
    cfg.path = path;
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_long_user_overflow()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    char user[300];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (user), .val = (embed_u8)('u'), .bytes = (EMBED_SIZEOF(user) - 1));
    user[EMBED_SIZEOF(user) - 1] = 0;
    cfg.user = user;
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_challenge_ti_ntlmv2_overflow()
{
    Mock m = make_mock();
    embed_u8 ti[500];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (ti), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ti)));
    m.chal_ti = ti;
    m.chal_ti_len = EMBED_SIZEOF(ti);
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_challenge_ti_authenticate_overflow()
{
    Mock m = make_mock();
    embed_u8 ti[400];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (ti), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ti)));
    m.chal_ti = ti;
    m.chal_ti_len = EMBED_SIZEOF(ti);
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_challenge_ti_spnego_overflow()
{
    Mock m = make_mock();
    embed_u8 ti[360];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (ti), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ti)));
    m.chal_ti = ti;
    m.chal_ti_len = EMBED_SIZEOF(ti);
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_av_eol_only()
{
    Mock m = make_mock();
    const embed_u8 ti[4] = {0x00, 0x00, 0x00, 0x00};
    m.chal_ti = ti;
    m.chal_ti_len = EMBED_SIZEOF(ti);
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
}

void test_av_skip_then_find()
{
    Mock m = make_mock();
    const embed_u8 ti[] = {
        0x02, 0x00, 0x04, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x07, 0x00, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44,
        0x07, 0x00, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x00, 0x00, 0x00,
    };
    m.chal_ti = ti;
    m.chal_ti_len = EMBED_SIZEOF(ti);
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
}

// The pair says that its value has eight octets, and the list ends before them.
void test_av_truncated_timestamp()
{
    Mock m = make_mock();
    const embed_u8 ti[4] = {0x07, 0x00, 0x08, 0x00};
    m.chal_ti = ti;
    m.chal_ti_len = EMBED_SIZEOF(ti);
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

typedef struct
{
    embed_u8 resp[512];
    embed_word protocore_resp_len;
    embed_word pos;
    embed_bool short_send;
} Canned;

static int canned_send(void *c, const embed_u8 *d, embed_word n)
{
    Canned *cn = (Canned *)c;
    (void)d;
    return cn->short_send ? 1 : (int)n;
}

static int canned_recv(void *c, embed_u8 *buf, embed_word cap)
{
    Canned *cn = (Canned *)c;
    if (cn->pos >= cn->protocore_resp_len)
    {
        return 0;
    }
    embed_word avail = cn->protocore_resp_len - cn->pos;
    embed_word take = avail < cap ? avail : cap;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (cn->resp + cn->pos), .bytes = (take));
    cn->pos += take;
    return (int)take;
}

static embed_u8 *protocore_resp_hdr(embed_u8 *msg, Smb2Command cmd, embed_u32 status)
{
    Smb2.build_header(smb2_work, msg, 64, cmd, 1, 5, 0x00A1, 0x1122334455667788ULL);
    w32(msg + 8, status);
    msg[16] |= 0x01;
    return msg + 64;
}

static void canned_frame(Canned *cn, const embed_u8 *msg, embed_word mlen)
{
    embed_word smb2_n = Smb2.transport_frame(smb2_work, cn->resp, EMBED_SIZEOF(cn->resp), msg, mlen);
    cn->protocore_resp_len = smb2_n;
    cn->pos = 0;
}

static SmbHandle make_handle()
{
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    h.session_id = 0x1122334455667788ULL;
    h.tree_id = 0x00A1;
    for (int i = 0; i < 16; i++)
    {
        h.file_id[i] = (embed_u8)(0xE0 + i);
    }
    h.file_size = 4096;
    h.next_message_id = 5;
    return h;
}

void test_read_arg()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, EMBED_NULL, EMBED_SIZEOF(buf),
                                                    &got, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value);
    SmbResult smb_client_value2 = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf),
                                                     EMBED_NULL, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value2);
    SmbResult smb_client_value3 = SmbClient.smb_read(protocore_smb_client_span(), EMBED_NULL, 0, buf, EMBED_SIZEOF(buf),
                                                     &got, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value3);
}

void test_read_send_io()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.short_send = EMBED_TRUE;
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_read_recv_io()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_read_bad_header()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_READ, SMB2_STATUS_SUCCESS);
    w16(b + 0, 17);
    b[2] = 80;
    w32(b + 4, 0);
    msg[0] = 0x00;
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_read_status_error()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_READ, 0xC0000022);
    w16(b + 0, 17);
    b[2] = 80;
    w32(b + 4, 0);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_read_bad_body()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_READ, SMB2_STATUS_SUCCESS);
    w16(b + 0, 99);
    b[2] = 80;
    w32(b + 4, 0);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_read_data_too_long()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[256] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_READ, SMB2_STATUS_SUCCESS);
    w16(b + 0, 17);
    b[2] = 80;
    w32(b + 4, 100);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (msg + 80), .val = (embed_u8)(0xAB), .bytes = (100));
    canned_frame(&cn, msg, 180);
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_read_zero_data()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_READ, SMB2_STATUS_SUCCESS);
    w16(b + 0, 17);
    b[2] = 80;
    w32(b + 4, 0);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 999;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_UINT32(0, got);
}

void test_write_arg()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, EMBED_NULL, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value);
    SmbResult smb_client_value2 = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                      EMBED_NULL, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value2);
    SmbResult smb_client_value3 = SmbClient.smb_write(protocore_smb_client_span(), EMBED_NULL, 0, data,
                                                      EMBED_SIZEOF(data), &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value3);
}

void test_write_send_io()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.short_send = EMBED_TRUE;
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_write_recv_io()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_write_recv_overflow()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.resp[0] = 0x00;
    cn.resp[1] = 0x00;
    cn.resp[2] = 0x20;
    cn.resp[3] = 0x00;
    cn.protocore_resp_len = 4;
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_write_bad_header()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_WRITE, SMB2_STATUS_SUCCESS);
    w16(b + 0, 17);
    w32(b + 4, 16);
    msg[0] = 0x00;
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_write_status_error()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_WRITE, 0xC0000022);
    w16(b + 0, 17);
    w32(b + 4, 16);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_write_bad_body()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_WRITE, SMB2_STATUS_SUCCESS);
    w16(b + 0, 99);
    w32(b + 4, 16);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_write_zero_count()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_WRITE, SMB2_STATUS_SUCCESS);
    w16(b + 0, 17);
    w32(b + 4, 0);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_write_count_too_big()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_WRITE, SMB2_STATUS_SUCCESS);
    w16(b + 0, 17);
    w32(b + 4, 999);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 data[16] = {0};
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_close_arg()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    SmbHandle h = make_handle();
    SmbResult smb_client_value =
        SmbClient.smb_close(protocore_smb_client_span(), EMBED_NULL, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value);
    SmbResult smb_client_value2 = SmbClient.smb_close(protocore_smb_client_span(), &h, EMBED_NULL, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value2);
    SmbResult smb_client_value3 = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, EMBED_NULL, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value3);
}

void test_close_send_io()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.short_send = EMBED_TRUE;
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_close_recv_overflow()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.resp[0] = 0x00;
    cn.resp[1] = 0xFF;
    cn.resp[2] = 0xFF;
    cn.resp[3] = 0xFF;
    cn.protocore_resp_len = 4;
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_close_recv_zero_len()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.resp[0] = 0x00;
    cn.resp[1] = 0x00;
    cn.resp[2] = 0x00;
    cn.resp[3] = 0x00;
    cn.protocore_resp_len = 4;
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_close_recv_trunc_body()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.resp[0] = 0x00;
    cn.resp[1] = 0x00;
    cn.resp[2] = 0x00;
    cn.resp[3] = 0x64;
    cn.protocore_resp_len = 4 + 40;
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_close_bad_header()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_CLOSE, SMB2_STATUS_SUCCESS);
    w16(b + 0, 60);
    msg[0] = 0x00;
    canned_frame(&cn, msg, 124);
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_close_status_error()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_CLOSE, 0xC0000022);
    w16(b + 0, 60);
    canned_frame(&cn, msg, 124);
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_close_bad_body()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_CLOSE, SMB2_STATUS_SUCCESS);
    w16(b + 0, 99);
    canned_frame(&cn, msg, 124);
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_open_arg_remaining_nulls()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value =
        SmbClient.smb_open(protocore_smb_client_span(), EMBED_NULL, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value);
    SmbResult smb_client_value2 =
        SmbClient.smb_open(protocore_smb_client_span(), &cfg, EMBED_NULL, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value2);
    SmbResult smb_client_value3 = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, EMBED_NULL, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value3);
    SmbResult smb_client_value4 = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, EMBED_NULL, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value4);
    cfg = make_cfg();
    cfg.pass = EMBED_NULL;
    SmbResult smb_client_value5 = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value5);
    cfg = make_cfg();
    cfg.share = EMBED_NULL;
    SmbResult smb_client_value6 = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value6);
    TEST_ASSERT_EQUAL_INT(0, m.req_count);
}

void test_open_null_domain()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    cfg.domain = EMBED_NULL;
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_HEX64(m.session_id, h.session_id);
    TEST_ASSERT_EQUAL_HEX32(m.tree_id, h.tree_id);
}

void test_tree_bad_header()
{
    Mock m = make_mock();
    m.fault_at_req = 4;
    m.fault_kind = FAULT_BAD_HEADER;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_create_bad_header()
{
    Mock m = make_mock();
    m.fault_at_req = 5;
    m.fault_kind = FAULT_BAD_HEADER;
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
}

void test_read_write_null_seam()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(buf)));
    embed_word n = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &n,
                                                    EMBED_NULL, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value);
    SmbResult smb_client_value2 = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &n,
                                                     canned_send, EMBED_NULL, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value2);
    SmbResult smb_client_value3 = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &n,
                                                      EMBED_NULL, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value3);
    SmbResult smb_client_value4 = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &n,
                                                      canned_send, EMBED_NULL, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_ARG, smb_client_value4);
}

void test_read_recv_overflow()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.resp[0] = 0x00;
    cn.resp[1] = 0x00;
    cn.resp[2] = 0x20;
    cn.resp[3] = 0x00;
    cn.protocore_resp_len = 4;
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 0;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, smb_client_value);
}

void test_read_eof_status()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_READ, SMB2_STATUS_END_OF_FILE);
    w16(b + 0, 17);
    b[2] = 80;
    w32(b + 4, 0);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 buf[16];
    embed_word got = 999;
    SmbResult smb_client_value = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got,
                                                    canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_UINT32(0, got);
    TEST_ASSERT_EQUAL_UINT64(6, h.next_message_id);
}

void test_write_no_extend()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    embed_u8 msg[128] = {0};
    embed_u8 *b = protocore_resp_hdr(msg, SMB2_WRITE, SMB2_STATUS_SUCCESS);
    w16(b + 0, 17);
    w32(b + 4, 16);
    canned_frame(&cn, msg, 80);
    SmbHandle h = make_handle();
    embed_u8 data[16];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (data), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(data)));
    embed_word wrote = 0;
    SmbResult smb_client_value = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                     &wrote, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_UINT32(16, wrote);
    TEST_ASSERT_EQUAL_HEX64(4096, h.file_size);
}

void test_close_bad_transport_prefix()
{
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cn), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cn)));
    cn.resp[0] = 0x01;
    cn.resp[1] = 0x00;
    cn.resp[2] = 0x00;
    cn.resp[3] = 0x50;
    cn.protocore_resp_len = 4;
    SmbHandle h = make_handle();
    SmbResult smb_client_value = SmbClient.smb_close(protocore_smb_client_span(), &h, canned_send, canned_recv, &cn);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, smb_client_value);
}

void test_signed_session_roundtrip()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    m.require_signing = EMBED_TRUE;
    m.creds = &cfg;
    for (int i = 0; i < 1200; i++)
    {
        m.file_data[i] = (embed_u8)(i * 17 + 5);
    }
    m.file_data_len = 1200;
    m.file_size = 1200;
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_TRUE(h.signing_active);
    TEST_ASSERT_TRUE(m.signing);

    embed_u8 buf[1200];
    embed_word got = 0;
    SmbResult smb_client_value2 =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value2);
    TEST_ASSERT_EQUAL_UINT32(1200, got);
    TEST_ASSERT_EQUAL_MEMORY(m.file_data, buf, 1200);

    embed_u8 wr[500];
    for (int i = 0; i < 500; i++)
    {
        wr[i] = (embed_u8)(i ^ 0x3C);
    }
    embed_word wrote = 0;
    SmbResult smb_client_value3 =
        SmbClient.smb_write(protocore_smb_client_span(), &h, 0, wr, EMBED_SIZEOF(wr), &wrote, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value3);
    TEST_ASSERT_EQUAL_UINT32(500, wrote);
    TEST_ASSERT_EQUAL_MEMORY(wr, m.file_data, 500);

    SmbResult smb_client_value4 = SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value4);
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
}

void test_signed_response_tampered()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    m.require_signing = EMBED_TRUE;
    m.creds = &cfg;
    m.corrupt_read_sig = EMBED_TRUE;
    for (int i = 0; i < 64; i++)
    {
        m.file_data[i] = (embed_u8)i;
    }
    m.file_data_len = 64;
    m.file_size = 64;
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    embed_u8 buf[64];
    embed_word got = 0;
    SmbResult smb_client_value2 =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value2);
}

void test_unsigned_session_when_not_required()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_FALSE(h.signing_active);
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
}

void test_open_signed_311_roundtrip()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    m.require_311 = EMBED_TRUE;
    m.creds = &cfg;
    for (int i = 0; i < 1400; i++)
    {
        m.file_data[i] = (embed_u8)(i * 23 + 11);
    }
    m.file_data_len = 1400;
    m.file_size = 1400;
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_TRUE(h.signing_active);
    TEST_ASSERT_EQUAL_INT(SMB2_SIGN_ALGO_AES_CMAC, h.signing_algo);
    TEST_ASSERT_TRUE(m.signing);
    TEST_ASSERT_EQUAL_INT(SMB2_SIGN_ALGO_AES_CMAC, m.sign_algo);

    embed_u8 buf[1400];
    embed_word got = 0;
    SmbResult smb_client_value2 =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value2);
    TEST_ASSERT_EQUAL_UINT32(1400, got);
    TEST_ASSERT_EQUAL_MEMORY(m.file_data, buf, 1400);

    embed_u8 wr[700];
    for (int i = 0; i < 700; i++)
    {
        wr[i] = (embed_u8)(i ^ 0x5A);
    }
    embed_word wrote = 0;
    SmbResult smb_client_value3 =
        SmbClient.smb_write(protocore_smb_client_span(), &h, 0, wr, EMBED_SIZEOF(wr), &wrote, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value3);
    TEST_ASSERT_EQUAL_UINT32(700, wrote);
    TEST_ASSERT_EQUAL_MEMORY(wr, m.file_data, 700);

    SmbResult smb_client_value4 = SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value4);
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
}

void test_signed_311_response_tampered()
{
    Mock m = make_mock();
    SmbConfig cfg = make_cfg();
    m.require_311 = EMBED_TRUE;
    m.creds = &cfg;
    m.corrupt_read_sig = EMBED_TRUE;
    for (int i = 0; i < 64; i++)
    {
        m.file_data[i] = (embed_u8)i;
    }
    m.file_data_len = 64;
    m.file_size = 64;
    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_EQUAL_INT(SMB2_SIGN_ALGO_AES_CMAC, h.signing_algo);
    embed_u8 buf[64];
    embed_word got = 0;
    SmbResult smb_client_value2 =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf), &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value2);
}

void test_open_encrypted_311_roundtrip()
{
    Mock m = make_mock();
    m.file_size = 300;
    SmbConfig cfg = make_cfg();
    cfg.desired_access = SMB2_FILE_GENERIC_READ | SMB2_FILE_GENERIC_WRITE;
    cfg.disposition = SMB2_FILE_OPEN_IF;
    m.require_311 = EMBED_TRUE;
    m.require_encrypt = EMBED_TRUE;
    m.creds = &cfg;

    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_TRUE(h.encrypt_active);
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);

    embed_u8 data[250];
    for (int i = 0; i < 250; i++)
    {
        data[i] = (embed_u8)(0xC0 ^ (i * 7));
    }
    embed_word wr = 0;
    SmbResult smb_client_value2 = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data), &wr,
                                                      mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value2);
    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(data), wr);

    embed_u8 buf[256];
    embed_word got = 0;
    SmbResult smb_client_value3 =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(data), &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value3);
    TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(data), got);
    TEST_ASSERT_EQUAL_MEMORY(data, buf, EMBED_SIZEOF(data));

    SmbResult smb_client_value4 = SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value4);
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
}

void test_encrypted_response_tampered()
{
    Mock m = make_mock();
    for (int i = 0; i < 100; i++)
    {
        m.file_data[i] = (embed_u8)i;
    }
    m.file_data_len = 100;
    m.file_size = 100;
    SmbConfig cfg = make_cfg();
    m.require_311 = EMBED_TRUE;
    m.require_encrypt = EMBED_TRUE;
    m.creds = &cfg;
    m.corrupt_read_sig = EMBED_TRUE;

    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
    TEST_ASSERT_TRUE(h.encrypt_active);
    embed_u8 buf[128];
    embed_word got = 0;
    SmbResult smb_client_value2 =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, 100, &got, mock_send, mock_recv, &m);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value2);
}

void test_open_encrypted_all_ciphers()
{
    const embed_u16 ciphers[4] = {SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES256_GCM, SMB2_ENCRYPTION_AES128_CCM,
                                  SMB2_ENCRYPTION_AES256_CCM};
    SmbConfig cfg = make_cfg();
    cfg.desired_access = SMB2_FILE_GENERIC_READ | SMB2_FILE_GENERIC_WRITE;
    cfg.disposition = SMB2_FILE_OPEN_IF;
    for (int ci = 0; ci < 4; ci++)
    {
        Mock m = make_mock();
        m.require_311 = EMBED_TRUE;
        m.require_encrypt = EMBED_TRUE;
        m.cipher = ciphers[ci];
        m.creds = &cfg;

        SmbHandle h;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
        char cmsg[48];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(cmsg), .cap = (embed_word)(EMBED_SIZEOF(cmsg)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("cipher 0x") - 1u), "cipher 0x"},
                                         {MMGR_FK_HEX, 4u, 0u, EMBED_NULL},
                                         MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VHEX((embed_u64)(ciphers[ci]))}, .nvals = 1u));
        SmbResult smb_client_value =
            SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT_MESSAGE(SMB_OK, smb_client_value, cmsg);
        TEST_ASSERT_TRUE(h.encrypt_active);
        TEST_ASSERT_EQUAL_UINT16(ciphers[ci], h.enc_cipher);
        TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);

        embed_u8 data[200];
        for (int i = 0; i < 200; i++)
        {
            data[i] = (embed_u8)(0x11 * ci + i * 5);
        }
        embed_word wr = 0;
        SmbResult smb_client_value2 = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                          &wr, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value2);
        TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(data), wr);
        embed_u8 buf[256];
        embed_word got = 0;
        SmbResult smb_client_value3 = SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(data),
                                                         &got, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value3);
        TEST_ASSERT_EQUAL_UINT32(EMBED_SIZEOF(data), got);
        TEST_ASSERT_EQUAL_MEMORY(data, buf, EMBED_SIZEOF(data));
        SmbResult smb_client_value4 = SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value4);
    }
}

void test_open_encrypted_share_requires_client_force()
{
    SmbConfig cfg = make_cfg();

    {
        Mock m = make_mock();
        m.require_311 = EMBED_TRUE;
        m.encrypt_share_only = EMBED_TRUE;
        m.creds = &cfg;
        SmbHandle h;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
        SmbResult smb_client_value =
            SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, smb_client_value);
    }

    {
        Mock m = make_mock();
        for (int i = 0; i < 60; i++)
        {
            m.file_data[i] = (embed_u8)(i + 1);
        }
        m.file_data_len = 60;
        m.file_size = 60;
        m.require_311 = EMBED_TRUE;
        m.encrypt_share_only = EMBED_TRUE;
        m.creds = &cfg;

        SmbConfig ecfg = cfg;
        ecfg.encrypt = EMBED_TRUE;
        SmbHandle h;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(h)));
        SmbResult smb_client_value =
            SmbClient.smb_open(protocore_smb_client_span(), &ecfg, &h, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value);
        TEST_ASSERT_TRUE(h.encrypt_active);
        embed_u8 buf[64];
        embed_word got = 0;
        SmbResult smb_client_value2 =
            SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, 60, &got, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value2);
        TEST_ASSERT_EQUAL_UINT32(60, got);
        TEST_ASSERT_EQUAL_MEMORY(m.file_data, buf, 60);
        SmbResult smb_client_value3 = SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m);
        TEST_ASSERT_EQUAL_INT(SMB_OK, smb_client_value3);
    }
}

// Open the file of @p cfg on @p m, and give the result.
static SmbResult mock_open(Mock *m, const SmbConfig *cfg, SmbHandle *h)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = h, .val = 0, .bytes = EMBED_SIZEOF(*h));
    return SmbClient.smb_open(protocore_smb_client_span(), cfg, h, mock_send, mock_recv, m);
}

// A server of SMB 3.1.1 that knows the credentials of @p cfg.
static Mock make_mock_311(const SmbConfig *cfg)
{
    Mock m = make_mock();
    m.require_311 = EMBED_TRUE;
    m.creds = cfg;
    return m;
}

// MS-SMB2 sec 3.2.4.2.4 and sec 3.3.5.7: a 3.1.1 server ends the connection at a TREE_CONNECT with no signature. Thus
// the client signs also where the server does not require it.
void test_a_311_session_has_signatures_without_a_requirement()
{
    SmbConfig cfg = make_cfg();
    Mock m = make_mock_311(&cfg);
    m.signing_optional = EMBED_TRUE;
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, mock_open(&m, &cfg, &h));
    TEST_ASSERT_TRUE(h.signing_active);
    TEST_ASSERT_EQUAL_INT(SMB_OK, SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
}

// Sec 3.2.5.3.1: the client takes the last SESSION_SETUP response of a 3.1.1 server only with a correct signature. Sec
// 3.2.5.2: the NEGOTIATE response must name the hash of the preauth integrity. No request for the share goes out.
void test_a_311_open_ends_at_a_changed_handshake()
{
    static const int AT[4] = {3, 3, 1, 1};
    static const int KIND[4] = {FAULT_NO_SIGNATURE, FAULT_BAD_BODY, FAULT_BAD_CONTEXT, FAULT_BAD_HASH};
    SmbConfig cfg = make_cfg();
    for (int i = 0; i < 4; i++)
    {
        Mock m = make_mock_311(&cfg);
        m.fault_at_req = AT[i];
        m.fault_kind = KIND[i];
        SmbHandle h;
        TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, mock_open(&m, &cfg, &h));
        TEST_ASSERT_EQUAL_INT(AT[i], m.req_count);
    }
}

// A guest session has no signature and no encryption key. The open completes, but not when the caller wants encryption.
void test_a_guest_session_is_in_the_clear()
{
    SmbConfig cfg = make_cfg();
    Mock m = make_mock_311(EMBED_NULL);
    m.cipher_offered = EMBED_TRUE;
    m.session_flags = SMB2_SESSION_FLAG_IS_GUEST;
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, mock_open(&m, &cfg, &h));
    TEST_ASSERT_FALSE(h.signing_active);
    TEST_ASSERT_FALSE(h.encrypt_active);

    cfg.encrypt = EMBED_TRUE;
    m = make_mock_311(EMBED_NULL);
    m.cipher_offered = EMBED_TRUE;
    m.session_flags = SMB2_SESSION_FLAG_IS_GUEST;
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, mock_open(&m, &cfg, &h));
    TEST_ASSERT_EQUAL_INT(3, m.req_count);
}

// The caller wants encryption, and the server has none. The client then sends no request for the share.
void test_a_server_with_no_cipher_gets_no_data()
{
    SmbConfig cfg = make_cfg();
    cfg.encrypt = EMBED_TRUE;
    Mock m = make_mock();
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, mock_open(&m, &cfg, &h));
    TEST_ASSERT_EQUAL_INT(3, m.req_count);

    m = make_mock_311(&cfg);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_PROTOCOL, mock_open(&m, &cfg, &h));
    TEST_ASSERT_EQUAL_INT(3, m.req_count);
}

// Sec 3.2.5.5: the flag of the share turns encryption on from the CREATE. A server that names a cipher and requires no
// encryption gets signatures only.
void test_the_share_flag_turns_encryption_on()
{
    SmbConfig cfg = make_cfg();
    Mock m = make_mock_311(&cfg);
    m.cipher_offered = EMBED_TRUE;
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, mock_open(&m, &cfg, &h));
    TEST_ASSERT_FALSE(h.encrypt_active);
    TEST_ASSERT_TRUE(h.signing_active);

    m = make_mock_311(&cfg);
    m.cipher_offered = EMBED_TRUE;
    m.share_flags = SMB2_SHAREFLAG_ENCRYPT_DATA;
    TEST_ASSERT_EQUAL_INT(SMB_OK, mock_open(&m, &cfg, &h));
    TEST_ASSERT_TRUE(h.encrypt_active);
    TEST_ASSERT_EQUAL_INT(SMB_OK, SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
}

// Sec 3.1.4.2: an SMB 3.0 session signs with AES-CMAC, and its key comes from fixed texts.
void test_an_smb_30_session_signs_with_cmac()
{
    SmbConfig cfg = make_cfg();
    Mock m = make_mock();
    m.dialect = (embed_u16)SMB2_DIALECT_0300;
    m.require_signing = EMBED_TRUE;
    m.creds = &cfg;
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, mock_open(&m, &cfg, &h));
    TEST_ASSERT_TRUE(h.signing_active);
    TEST_ASSERT_EQUAL_INT(SMB2_SIGN_ALGO_AES_CMAC, h.signing_algo);
    TEST_ASSERT_EQUAL_INT(SMB_OK, SmbClient.smb_close(protocore_smb_client_span(), &h, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
}

// Sec 3.2.5.1.5: a server sends STATUS_PENDING ahead of an answer that takes time. The client reads the final answer of
// each request behind it, in the clear, with signatures and in an encrypted session. Two of them end the open.
void test_a_pending_answer_comes_before_the_final_one()
{
    SmbConfig cfg = make_cfg();
    for (int session = 0; session < 3; session++)
    {
        for (int request = 1; request <= 5; request++)
        {
            for (int count = 1; count <= 2; count++)
            {
                Mock m = session ? make_mock_311(&cfg) : make_mock();
                m.require_encrypt = (embed_bool)(session == 2);
                m.pending_at_req = request;
                m.pending_count = count;
                SmbHandle h;
                const SmbResult opened = mock_open(&m, &cfg, &h);
                if (count == 1)
                {
                    TEST_ASSERT_EQUAL_INT(SMB_OK, opened);
                    TEST_ASSERT_EQUAL_INT(5, m.req_count);
                }
                else
                {
                    TEST_ASSERT_NOT_EQUAL_INT(SMB_OK, opened);
                    TEST_ASSERT_EQUAL_INT(request, m.req_count);
                }
            }
        }
    }
}

// A TRANSFORM_HEADER takes octets of the same buffer. A file larger than the buffer goes out and comes back whole.
void test_a_large_file_in_an_encrypted_session()
{
    static embed_u8 data[4000];
    static embed_u8 back[4000];
    for (embed_word i = 0; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)(i * 31u + (i >> 8));
    }
    SmbConfig cfg = make_cfg();
    Mock m = make_mock_311(&cfg);
    m.require_encrypt = EMBED_TRUE;
    m.file_size = 0;
    SmbHandle h;
    TEST_ASSERT_EQUAL_INT(SMB_OK, mock_open(&m, &cfg, &h));
    embed_word count = 0;
    TEST_ASSERT_EQUAL_INT(SMB_OK, SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, EMBED_SIZEOF(data),
                                                      &count, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(data), count);
    m.rx_len = 0;
    m.rx_pos = 0;
    TEST_ASSERT_EQUAL_INT(SMB_OK, SmbClient.smb_read(protocore_smb_client_span(), &h, 0, back, EMBED_SIZEOF(back),
                                                     &count, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(data), count);
    TEST_ASSERT_EQUAL_MEMORY(data, back, EMBED_SIZEOF(data));
}

// Each fault of the transport and of the message in an encrypted session has its own result, and the nonce of the
// handle goes on. A handle that names no cipher sends nothing.
void test_the_faults_of_an_encrypted_session()
{
    embed_u8 buf[16];
    embed_word got = 0;
    Canned cn;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &cn, .val = 0, .bytes = EMBED_SIZEOF(cn));
    SmbHandle h = make_handle();
    h.encrypt_active = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf,
                                                               EMBED_SIZEOF(buf), &got, canned_send, canned_recv, &cn));
    h.enc_cipher = SMB2_ENCRYPTION_AES128_GCM;
    cn.short_send = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf),
                                                         &got, canned_send, canned_recv, &cn));
    cn.short_send = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(SMB_ERR_IO, SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, EMBED_SIZEOF(buf),
                                                         &got, canned_send, canned_recv, &cn));
    static const embed_u8 LONG[4] = {0x00, 0x01, 0x00, 0x00};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cn.resp, .src = LONG, .bytes = EMBED_SIZEOF(LONG));
    cn.protocore_resp_len = EMBED_SIZEOF(LONG);
    TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf,
                                                               EMBED_SIZEOF(buf), &got, canned_send, canned_recv, &cn));
    TEST_ASSERT_EQUAL_UINT64(4u, h.enc_nonce);
}

// A pinned cipher goes to the front of the offer, and the others keep their order. A value that is no cipher changes
// nothing.
void test_a_pinned_cipher_is_the_first_of_the_offer()
{
    static const embed_u16 PIN[4] = {SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES256_GCM, SMB2_ENCRYPTION_AES256_CCM,
                                     0x7777};
    static const embed_u16 OFFER[4][4] = {
        {SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES256_GCM, SMB2_ENCRYPTION_AES128_CCM,
         SMB2_ENCRYPTION_AES256_CCM},
        {SMB2_ENCRYPTION_AES256_GCM, SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES128_CCM,
         SMB2_ENCRYPTION_AES256_CCM},
        {SMB2_ENCRYPTION_AES256_CCM, SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES256_GCM,
         SMB2_ENCRYPTION_AES128_CCM},
        {SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES256_GCM, SMB2_ENCRYPTION_AES128_CCM,
         SMB2_ENCRYPTION_AES256_CCM},
    };
    for (int i = 0; i < 4; i++)
    {
        SmbConfig cfg = make_cfg();
        cfg.cipher_pref = PIN[i];
        Mock m = make_mock_311(&cfg);
        SmbHandle h;
        TEST_ASSERT_EQUAL_INT(SMB_OK, mock_open(&m, &cfg, &h));
        for (int j = 0; j < 4; j++)
        {
            TEST_ASSERT_EQUAL_HEX16(OFFER[i][j], m.offer[j]);
        }
    }
}

// The secure pool gives the borrow of each key derivation. With no room for it, the open ends and no key of zeros or of
// old octets signs or encrypts a message.
void test_a_full_secure_pool_ends_the_open()
{
    SmbConfig cfg = make_cfg();
    // The digests of NTLM fit in the room that stays, and the KDF does not.
    static const embed_word ROOM[3] = {0u, IDEMIP_KDF_COUNTER_WORK_BYTES - 32u, 0u};
    static const int AT[3] = {2, 2, 3};
    for (int i = 0; i < 3; i++)
    {
        Mock m = make_mock_311(&cfg);
        m.cipher_offered = EMBED_TRUE;
        m.hold_at_req = AT[i];
        m.hold_room = ROOM[i];
        SmbHandle h;
        const SmbResult opened = mock_open(&m, &cfg, &h);
        protocore_secure_guard()->buf_release(m.hold, protocore_secure_owner());
        TEST_ASSERT_NOT_NULL(m.hold);
        TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, opened);
        TEST_ASSERT_EQUAL_INT(AT[i], m.req_count);
    }
}

// The pool is full before the login starts, or it has room for a part of the steps. Each size opens the file or gives
// an overflow, and no step goes on with a key that it did not get.
void test_each_size_of_the_secure_pool()
{
    SmbConfig cfg = make_cfg();
    for (int at = 1; at <= 2; at++)
    {
        SmbResult opened = SMB_ERR_OVERFLOW;
        for (embed_word room = 0u; opened != SMB_OK; room += 16u)
        {
            Mock m = make_mock_311(&cfg);
            m.cipher_offered = EMBED_TRUE;
            m.hold_at_req = at;
            m.hold_room = room;
            SmbHandle h;
            TEST_ASSERT_TRUE(room < secure_room());
            opened = mock_open(&m, &cfg, &h);
            protocore_secure_guard()->buf_release(m.hold, protocore_secure_owner());
            TEST_ASSERT_NOT_NULL(m.hold);
            TEST_ASSERT_TRUE(opened == SMB_OK || opened == SMB_ERR_OVERFLOW);
            TEST_ASSERT_TRUE(m.req_count >= at);
        }
    }
}

// The target information of the server sets the size of the NTLM answer. Each size opens the file or gives an overflow.
// No size sends a cut answer.
void test_each_size_of_the_target_information()
{
    static embed_u8 ti[PROTOCORE_SMB_BUF / 2];
    embed_word opened = 0;
    embed_word refused = 0;
    for (embed_word length = 8; length <= EMBED_SIZEOF(ti); length++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = ti, .val = 0x41, .bytes = EMBED_SIZEOF(ti));
        w16(ti, 2);
        w16(ti + 2, (embed_u16)(length - 8u));
        w32(ti + length - 4u, 0);
        SmbConfig cfg = make_cfg();
        Mock m = make_mock();
        m.require_signing = EMBED_TRUE;
        m.creds = &cfg;
        m.chal_ti = ti;
        m.chal_ti_len = length;
        SmbHandle h;
        const SmbResult result = mock_open(&m, &cfg, &h);
        if (result == SMB_OK)
        {
            TEST_ASSERT_EQUAL_size_t(0u, refused);
            TEST_ASSERT_EQUAL_INT(0, m.bad_req_sigs);
            opened++;
        }
        else
        {
            TEST_ASSERT_EQUAL_INT(SMB_ERR_OVERFLOW, result);
            TEST_ASSERT_EQUAL_INT(2, m.req_count);
            refused++;
        }
    }
    TEST_ASSERT_NOT_EQUAL(0u, opened);
    TEST_ASSERT_NOT_EQUAL(0u, refused);
}
