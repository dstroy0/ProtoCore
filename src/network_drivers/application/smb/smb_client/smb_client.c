// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file smb_client.c
 * @brief SMB2 client dialogue engine (see smb_client.h). Drives the wire codecs through the real
 *        NEGOTIATE / NTLMv2 SESSION_SETUP / TREE_CONNECT / CREATE exchange over a send/recv seam.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SMB

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/smb_client/smb_client.h"
#include "server/core/worker/worker.h" // The persistent end that holds the key material of this module.
#include "shared/utf8/utf8.h"          // Utf8.to_utf16le: the form of each text in a message

#include "crypto/rng/rng.h" // protocore_rand_fill: the client GUID, salt and challenge
#include "network_drivers/application/smb/ntlm/ntlm.h"
#include "network_drivers/application/smb/ntlmssp/ntlmssp.h"
#include "network_drivers/application/smb/smb2/smb2.h"
#include "network_drivers/application/smb/spnego/spnego.h"

// Every request that this engine builds must fit the shared tx buffer. The request builders return 0 when it does not
// fit. Pin the relationship here, and do not leave it to each `if (!mlen)`. PROTOCORE_SMB_BUF is a plain #ifndef with
// no floor. Without this, a small override turns every exchange into SMB_ERR_OVERFLOW at run time, with no report, and
// the build does not fail.
//
// CREATE is the case that sets the limit. It frames a 64-byte SMB2 header + a 56-byte body around a path. utf16le() can
// fill the path to EMBED_SIZEOF(SMB_CLIENT_CTX(work)->utf16) == PROTOCORE_SMB_BUF/2. The builders get EMBED_SIZEOF(tx)
// - 4, because a separate write puts the 4-byte NetBIOS length prefix:
//
// An encrypted request also carries a TRANSFORM_HEADER in the same space.
EMBED_STATIC_ASSERT(
    PROTOCORE_SMB2_TRANSFORM_HDR_LEN + 64 + 56 + PROTOCORE_SMB_BUF / 2 <= PROTOCORE_SMB_BUF - 4,
    "PROTOCORE_SMB_BUF is too small to frame a CREATE around a full-length path (52B transform header + "
    "64B header + 56B body + PROTOCORE_SMB_BUF/2 path must fit PROTOCORE_SMB_BUF-4)");
// NEGOTIATE: the header, the fixed body, five dialects, and three contexts, each on a boundary of 8 octets.
EMBED_STATIC_ASSERT(64 + 48 + 48 + 16 + 10 + 2 * PROTOCORE_SMB2_MAX_OFFER_CIPHERS <= PROTOCORE_SMB_BUF - 4,
                    "PROTOCORE_SMB_BUF is too small to frame a NEGOTIATE with its three contexts");
// WRITE is the other case that carries a payload. Its chunk_max stays 128 octets short, and an encrypted WRITE stays
// a TRANSFORM_HEADER shorter.
EMBED_STATIC_ASSERT(64 + 48 + (PROTOCORE_SMB_BUF - 128) <= PROTOCORE_SMB_BUF - 4,
                    "PROTOCORE_SMB_BUF is too small to frame a WRITE around a full chunk");
// SESSION_SETUP round 2 wraps the NTLMSSP AUTHENTICATE blob, capped at EMBED_SIZEOF(SMB_CLIENT_CTX(work)->sp2).
EMBED_STATIC_ASSERT(64 + 24 + PROTOCORE_SMB_BUF / 2 <= PROTOCORE_SMB_BUF - 4,
                    "PROTOCORE_SMB_BUF is too small to frame a SESSION_SETUP around a full security blob");

// Give the UTF-16LE form of @p text to the @p cap octets at @p out. Gives its length, or 0 when it does not fit. With
// EMBED_NULL for @p out, the call only sets Utf8V.ok, which tells whether the text is UTF-8.
static embed_word utf16le(const embed_u8 *work, const char *text, embed_u8 *out, embed_word cap)
{
    Utf8V.utf16_args.text = text;
    Utf8V.utf16_args.out = out;
    Utf8V.utf16_args.cap = cap;
    Utf8V.utf16_args.upper = EMBED_FALSE;
    Utf8.to_utf16le(work);
    return Utf8V.n;
}

// True when each text of @p cfg is UTF-8. The messages have them in UTF-16LE, and another text has no such form.
static embed_bool smb_texts_ok(const embed_u8 *work, const SmbConfig *cfg)
{
    const char *const texts[] = {cfg->user, cfg->pass, cfg->domain, cfg->workstation, cfg->share, cfg->path};
    for (embed_word row = 0u; row < EMBED_SIZEOF(texts) / EMBED_SIZEOF(texts[0]); row++)
    {
        (void)utf16le(work, texts[row], EMBED_NULL, 0u);
        if (!Utf8V.ok)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// Find the MsvAvTimestamp (AvId 7) FILETIME in a CHALLENGE target-info blob; copy 8 bytes, else 0-fill.
static void find_av_timestamp(const embed_u8 *ti, embed_word ti_len, embed_u8 out[8])
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = 8);
    embed_word p = 0;
    while (p + 4 <= ti_len)
    {
        embed_u16 id = (embed_u16)(ti[p] | (ti[p + 1] << 8));
        embed_u16 len = (embed_u16)(ti[p + 2] | (ti[p + 3] << 8));
        p += 4;
        if (id == 0) // MsvAvEOL
        {
            break;
        }
        if (id == 7 && len == 8 && p + 8 <= ti_len)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = ti + p, .bytes = 8);
            return;
        }
        p += len;
    }
}

static embed_bool read_exact(SmbRecvFn recv, void *ctx, embed_u8 *buf, embed_word n)
{
    embed_word got = 0;
    while (got < n)
    {
        int r = recv(ctx, buf + got, n - got);
        if (r <= 0)
        {
            return EMBED_FALSE;
        }
        got += (embed_word)r;
    }
    return EMBED_TRUE;
}

// Frame the SMB2 message that sits at frame+4 (msg_len bytes) with the Direct-TCP prefix and send it.
static embed_bool send_msg(SmbSendFn send, void *ctx, embed_u8 *frame, embed_word msg_len)
{
    frame[0] = 0x00;
    frame[1] = (embed_u8)(msg_len >> 16);
    frame[2] = (embed_u8)(msg_len >> 8);
    frame[3] = (embed_u8)msg_len;
    embed_word total = 4 + msg_len;
    return send(ctx, frame, total) == (int)total;
}

// Receive one Direct-TCP-framed SMB2 message into rx; return its length, -2 on overflow, -1 on IO.
static int recv_msg(SmbRecvFn recv, void *ctx, embed_u8 *rx, embed_word cap)
{
    embed_u8 pre[4];
    if (!read_exact(recv, ctx, pre, 4) || pre[0] != 0x00)
    {
        return -1;
    }
    embed_word len = ((embed_word)pre[1] << 16) | ((embed_word)pre[2] << 8) | pre[3];
    if (len == 0 || len > cap)
    {
        return len ? -2 : -1;
    }
    if (!read_exact(recv, ctx, rx, len))
    {
        return -1;
    }
    return (int)len;
}

// The work buffers of the SMB dialogue, kept off the stack of the caller. smb_open alone needs ~4 KB, which overflows
// the default 8 KB Arduino loopTask. On hardware, that shows as "Stack canary watchpoint triggered". The client drives
// one sequential dialogue at a time (open -> read/write -> close). Thus a single owned work set is correct. It is not
// reentrant across two concurrent SMB connections.
typedef struct
{
    embed_u8 tx[PROTOCORE_SMB_BUF];
    embed_u8 rx[PROTOCORE_SMB_BUF];
    embed_u8 nt_resp[PROTOCORE_SMB_BUF / 2];
    embed_u8 ntauth[PROTOCORE_SMB_BUF / 2];
    embed_u8 sp2[PROTOCORE_SMB_BUF / 2];
    embed_u8 utf16[PROTOCORE_SMB_BUF / 2];
    embed_u8 ti[PROTOCORE_SMB_BUF / 2]; ///< the CHALLENGE target-info with the MsvAvFlags MIC bit set (NTLMv2 input)
    EMBED_ALIGN(IDEMIP_ALIGN)
    embed_u8 crypto_work[IDEMIP_SHA512_WORK_BYTES]; ///< the preauth hash, or the MAC of a message: one at a time
} SmbClientCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SMB_CLIENT_OFF_CTX 0u
EMBED_STATIC_ASSERT(SMB_CLIENT_OFF_CTX + EMBED_SIZEOF(SmbClientCtx) <= PROTOCORE_SMB_CLIENT_BORROW,
                    "PROTOCORE_SMB_CLIENT_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    SMB_CLIENT_OFF_CTX % EMBED_ALIGNOF(SmbClientCtx) == 0,
    "SMB_CLIENT_OFF_CTX is not a multiple of alignof(SmbClientCtx) - SMB_CLIENT_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SMB_CLIENT_CTX(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SmbClientCtx *)(const void *)((w) + SMB_CLIENT_OFF_CTX),                              \
        default: (SmbClientCtx *)(void *)((w) + SMB_CLIENT_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SMB_CLIENT_BORROW persistent bytes
} SmbClientOwnCtx;
static SmbClientOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(smb_client_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SMB_CLIENT_BORROW));
LocusCarcerum(smb_client_span_site, MMGR_MAXIMUM_SECURITY(smb_client_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_smb_client_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&smb_client_span_site.smb_client_span_cells,
                                                                 PROTOCORE_SMB_CLIENT_BORROW);
    }
    return s_own.borrow;
}

// The keys of one SESSION_SETUP. A cell of the secure pool has them, and the pool clears it at the release.
typedef struct
{
    embed_u8 nt_hash[16]; ///< MD4 of the password
    embed_u8 owf[16];     ///< the NTOWFv2
    embed_u8 session[16]; ///< the NTLMv2 session key
    embed_u8 sign[16];    ///< the signature key
} SmbSetupKeys;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(SmbSetupKeys) <= PROTOCORE_SMB_KEYS_BORROW,
                    "the arena has no room for the keys of a session");

// The SMB message signature state of a session. It is the algorithm (HMAC-SHA256 for SMB 2.x, AES-CMAC for SMB 3.x),
// and the 16-byte signature key. It is also a flag that tells if the server required signatures. When active, this
// engine signs every request in place. Every response must carry a matching signature (MS-SMB2 §3.1.4.1 / §3.1.5.1).
typedef struct
{
    embed_bool active;
    Smb2SignAlgo algo;
    embed_u8 key[16];
} SmbSign;

// The SMB 3.x transport encryption state of a session. When @ref active is true, the engine wraps every request in a
// TRANSFORM_HEADER, and does not sign it. The negotiated AEAD is AES-128/256-GCM or AES-128/256-CCM. Every response
// must decrypt (MS-SMB2 §3.1.4.3/4).
//
// The flag @ref available means that the engine derived the cipher keys (the server negotiated a cipher), before
// encryption becomes necessary. The field @ref cipher is the negotiated Smb2Cipher id, which selects the key and nonce
// length. The field @ref nonce is a monotonic counter for each session, and MUST never repeat for a given key. Thus
// callers keep it across requests (on the SmbHandle for read/write/close).
typedef struct
{
    embed_bool active;
    embed_bool available;
    embed_u16 cipher;
    embed_u8 c2s[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u8 s2c[PROTOCORE_SMB2_MAX_CIPHER_KEY_LEN];
    embed_u64 session_id;
    embed_u64 nonce;
} SmbCrypt;

// Sign / verify a message with the session's negotiated algorithm.
static void smb_apply_sign(embed_u8 *work, const SmbSign *s, embed_u8 *msg, embed_word len)
{
    if (s->algo == SMB2_SIGN_ALGO_AES_CMAC)
    {
        Smb2.sign_cmac(work, SMB_CLIENT_CTX(work)->crypto_work, s->key, msg, len);
    }
    else
    {
        Smb2.sign(work, SMB_CLIENT_CTX(work)->crypto_work, s->key, msg, len);
    }
}
static embed_bool smb_check_sign(embed_u8 *work, const SmbSign *s, embed_u8 *msg, embed_word len)
{
    if (s->algo == SMB2_SIGN_ALGO_AES_CMAC)
    {
        embed_bool smb2_ok = Smb2.verify_cmac(work, SMB_CLIENT_CTX(work)->crypto_work, s->key, msg, len);
        return smb2_ok;
    }
    embed_bool smb2_ok = Smb2.verify(work, SMB_CLIENT_CTX(work)->crypto_work, s->key, msg, len);
    return smb2_ok;
}

// Receive one answer into the receive buffer, and decrypt it with the keys of @p seal when that is not EMBED_NULL.
// Gives its length, or -1 with the reason in @p res.
static int smb_reply(embed_u8 *work, SmbRecvFn recv, void *ctx, const SmbCrypt *seal, SmbResult *res)
{
    const int length = recv_msg(recv, ctx, SMB_CLIENT_CTX(work)->rx, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->rx));
    if (length < 0)
    {
        *res = (length == -2) ? SMB_ERR_OVERFLOW : SMB_ERR_IO;
        return -1;
    }
    if (seal == EMBED_NULL)
    {
        return length;
    }
    // The text takes the place of its ciphertext. A bad tag gives no text, and an answer with no TRANSFORM_HEADER gives
    // none. An answer shorter than that header is a refusal, and thus the room behind it needs no check here.
    // Explicit cast takes a length that is not negative
    const embed_word plain_length =
        Smb2.decrypt(work, seal->cipher, seal->s2c, SMB_CLIENT_CTX(work)->rx, (embed_word)length,
                     SMB_CLIENT_CTX(work)->rx + PROTOCORE_SMB2_TRANSFORM_HDR_LEN,
                     EMBED_SIZEOF(SMB_CLIENT_CTX(work)->rx) - PROTOCORE_SMB2_TRANSFORM_HDR_LEN);
    if (plain_length == 0)
    {
        *res = SMB_ERR_PROTOCOL;
        return -1;
    }
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = SMB_CLIENT_CTX(work)->rx,
               .src = SMB_CLIENT_CTX(work)->rx + PROTOCORE_SMB2_TRANSFORM_HDR_LEN, .bytes = plain_length);
    return (int)plain_length; // Explicit cast keeps the length, which PROTOCORE_SMB_BUF bounds
}

// True for an interim answer (MS-SMB2 sec 3.2.5.1.5): the server works on the request, and the answer comes later.
static embed_bool smb_reply_pending(const embed_u8 *work, embed_word length)
{
    Smb2Header answer;
    return (embed_bool)(Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, length, &answer) &&
                        answer.status == PROTOCORE_SMB2_STATUS_PENDING);
}

// Send the framed message in SMB_CLIENT_CTX(work)->tx (mlen bytes at tx+4), and receive the reply into
// SMB_CLIENT_CTX(work)->rx. When @p sign is active, the call signs the request before it sends it, and verifies the
// response signature. An absent or wrong signature fails closed as SMB_ERR_PROTOCOL. Returns the reply length (>=0), or
// -1 with *res set to the mapped IO / overflow / protocol error.
//
// MS-SMB2 sec 3.2.5.1.5: a server that needs time sends one STATUS_PENDING response ahead of the final response. That
// first response gives no result, and it can come with no signature. The call reads past one of them.
static int smb_round_trip(embed_u8 *work, SmbSendFn send, SmbRecvFn recv, void *ctx, embed_word mlen,
                          const SmbSign *sign, SmbCrypt *crypt, SmbResult *res)
{
    // Encrypted path (SMB 3.x): wrap the plaintext request (tx+4) in a TRANSFORM_HEADER into rx+4, and send it. Receive
    // the wrapped reply into rx, and decrypt it in place. Encryption replaces the signature, because the AEAD tag is
    // the integrity check. Thus a message never has both.
    const embed_bool sealed = (embed_bool)(crypt && crypt->active);
    const embed_bool with_signature = (embed_bool)(!sealed && sign && sign->active);
    if (sealed)
    {
        embed_u8 nonce[PROTOCORE_SMB2_NONCE_FIELD_LEN] = {0};
        const embed_u64 ctr = crypt->nonce++; // unique per key: never reuse a nonce. Thus advance every message
        for (int i = 0; i < 8; i++)
        {
            nonce[i] = (embed_u8)(ctr >> (8 * i));
        }
        embed_word smb2_n =
            Smb2.encrypt(work, crypt->cipher, crypt->c2s, nonce, crypt->session_id, SMB_CLIENT_CTX(work)->tx + 4, mlen,
                         SMB_CLIENT_CTX(work)->rx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->rx) - 4);
        embed_word tlen = smb2_n;
        // The secure pool is full, or the handle names no cipher. A request never goes out in the clear.
        if (tlen == 0)
        {
            *res = SMB_ERR_OVERFLOW;
            return -1;
        }
        if (!send_msg(send, ctx, SMB_CLIENT_CTX(work)->rx, tlen))
        {
            *res = SMB_ERR_IO;
            return -1;
        }
    }
    else
    {
        if (with_signature)
        {
            smb_apply_sign(work, sign, SMB_CLIENT_CTX(work)->tx + 4, mlen);
        }
        if (!send_msg(send, ctx, SMB_CLIENT_CTX(work)->tx, mlen))
        {
            *res = SMB_ERR_IO;
            return -1;
        }
    }

    const SmbCrypt *const seal = sealed ? crypt : EMBED_NULL;
    int rl = smb_reply(work, recv, ctx, seal, res);
    if (rl >= 0 && smb_reply_pending(work, (embed_word)rl)) // Explicit cast takes a length that is not negative
    {
        rl = smb_reply(work, recv, ctx, seal, res);
    }
    if (rl < 0)
    {
        return -1;
    }
    if (with_signature && !smb_check_sign(work, sign, SMB_CLIENT_CTX(work)->rx, (embed_word)rl))
    {
        *res = SMB_ERR_PROTOCOL;
        return -1;
    }
    return rl;
}

// Step 1 - NEGOTIATE: advertise SMB 2.0.2 .. 3.1.1, with the mandatory 3.1.1 preauth-integrity context and an AES-CMAC
// signature context. Then confirm that the negotiate response of the server parses. Reports the SecurityMode of the
// server in *sec_mode, and the chosen DialectRevision in *dialect. Thus smb_open picks HMAC or AES-CMAC signatures.
//
// It seeds the 3.1.1 preauth-integrity hash chain, and folds the NEGOTIATE request/response into it (MS-SMB2 §3.1.5.2).
// The salt is a fresh random blob, and lives only in the request bytes that feed the hash. Thus it needs no separate
// storage.
static SmbResult smb_negotiate(embed_u8 *work, SmbSendFn send, SmbRecvFn recv, void *ctx, embed_u16 *sec_mode,
                               embed_u16 *dialect, embed_u16 *cipher, SmbPreauth *preauth,
                               const embed_u16 *offer_ciphers, embed_word offer_count)
{
    embed_u8 guid[16];
    embed_u8 salt[32];
    RngV.fill_args.out = guid;
    RngV.fill_args.len = 16;
    Rng.fill(protocore_rng_span());
    RngV.fill_args.out = salt;
    RngV.fill_args.len = EMBED_SIZEOF(salt);
    Rng.fill(protocore_rng_span());
    embed_word smb2_n =
        Smb2.build_negotiate_311(work, SMB_CLIENT_CTX(work)->tx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4, guid,
                                 SMB2_NEGOTIATE_SIGNING_ENABLED, salt, EMBED_SIZEOF(salt), offer_ciphers, offer_count);
    embed_word mlen = smb2_n;

    // Seed the preauth-integrity hash and fold the NEGOTIATE request (the bytes are final - NEGOTIATE is
    // never signed). The chain is only consumed when the server chooses 3.1.1, but folding is harmless
    // otherwise.
    Smb2.preauth_init(work, preauth);
    Smb2.preauth_update(work, SMB_CLIENT_CTX(work)->crypto_work, preauth, SMB_CLIENT_CTX(work)->tx + 4, mlen);

    SmbResult rt = SMB_ERR_IO;
    // NEGOTIATE precedes authentication. Thus there is no session key yet: never signed.
    int rl = smb_round_trip(work, send, recv, ctx, mlen, EMBED_NULL, EMBED_NULL, &rt);
    if (rl < 0)
    {
        return rt;
    }
    Smb2.preauth_update(work, SMB_CLIENT_CTX(work)->crypto_work, preauth, SMB_CLIENT_CTX(work)->rx,
                        (embed_word)rl); // fold the NEGOTIATE response
    Smb2NegotiateResp neg;
    embed_bool smb2_ok = Smb2.parse_negotiate_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &neg);
    if (!smb2_ok)
    {
        return SMB_ERR_PROTOCOL;
    }
    *sec_mode = neg.security_mode;
    *dialect = neg.dialect;
    // The negotiated encryption cipher lives in the 3.1.1 ENCRYPTION_CAPABILITIES context. 0 = none offered /
    // accepted -> the session stays unencrypted. The server picks one of the ciphers we offered (any of the
    // four SMB 3.1.1 ciphers - AES-128/256-GCM, AES-128/256-CCM), in our preference order.
    *cipher = 0;
    if (neg.dialect == (embed_u16)SMB2_DIALECT_0311)
    {
        Smb2NegotiateContexts nc;
        smb2_ok = Smb2.parse_negotiate_contexts(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &nc);
        // MS-SMB2 sec 3.2.5.2: a 3.1.1 response names the hash of the preauth integrity. The keys come from it.
        if (!smb2_ok || nc.hash_algorithm != SMB2_PREAUTH_INTEGRITY_SHA512)
        {
            return SMB_ERR_PROTOCOL;
        }
        *cipher = nc.have_encryption ? nc.cipher : 0;
    }
    return SMB_OK;
}

// Steps 2-4 - NTLMv2 SESSION_SETUP: SPNEGO/NTLMSSP negotiate, compute the NTLMv2 response to the server challenge, then
// authenticate. Fills *session_id from the SessionId of the server. Passes the SESSION_SETUP messages through the 3.1.1
// preauth-integrity chain (@p preauth, seeded by smb_negotiate).
//
// It fills *sign with the signer of the dialect. For SMB 2.x, that is HMAC-SHA256 over the NTLMv2 session key. For
// SMB 3.x, it is AES-CMAC over the SP800-108-derived signature key, from the final preauth hash. The signer is active
// when the server requires signatures (@p want_signing), and always with SMB 3.1.1. A GUEST/EMBED_NULL session has
// none.
static SmbResult smb_session_login(embed_u8 *work, SmbSetupKeys *keys, const SmbConfig *cfg, const char *domain,
                                   embed_bool want_signing, embed_u16 dialect, embed_u16 cipher, SmbPreauth *preauth,
                                   SmbSendFn send, SmbRecvFn recv, void *ctx, embed_u64 *session_id, SmbSign *sign,
                                   SmbCrypt *crypt)
{
    // 2. SESSION_SETUP round 1: NTLMSSP NEGOTIATE wrapped in SPNEGO
    embed_u8 ntneg[64];
    embed_u8 sp1[128];
    embed_word ntlmssp_n = Ntlmssp.build_negotiate(work, ntneg, EMBED_SIZEOF(ntneg), NTLMSSP_CLIENT_DEFAULT_FLAGS);
    embed_word ntneg_n = ntlmssp_n;
    embed_word spnego_n = Spnego.wrap_negotiate(work, ntneg, ntneg_n, sp1, EMBED_SIZEOF(sp1));
    embed_word sp1_n = spnego_n;
    embed_word smb2_n =
        Smb2.build_session_setup(work, SMB_CLIENT_CTX(work)->tx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4, 1, 0,
                                 SMB2_NEGOTIATE_SIGNING_ENABLED, sp1, sp1_n);
    embed_word mlen = smb2_n;
    Smb2.preauth_update(work, SMB_CLIENT_CTX(work)->crypto_work, preauth, SMB_CLIENT_CTX(work)->tx + 4,
                        mlen); // fold SESSION_SETUP request 1 (unsigned)
    SmbResult rt = SMB_ERR_IO;
    // Round 1 precedes the session key. Thus it is never signed.
    int rl = smb_round_trip(work, send, recv, ctx, mlen, EMBED_NULL, EMBED_NULL, &rt);
    if (rl < 0)
    {
        return rt;
    }
    Smb2.preauth_update(work, SMB_CLIENT_CTX(work)->crypto_work, preauth, SMB_CLIENT_CTX(work)->rx,
                        (embed_word)rl); // fold SESSION_SETUP response 1
    Smb2Header h1;
    embed_bool smb2_ok = Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &h1);
    if (!smb2_ok || h1.status != SMB2_STATUS_MORE_PROCESSING_REQUIRED)
    {
        return SMB_ERR_AUTH;
    }
    *session_id = h1.session_id;
    Smb2SessionSetupResp ss1;
    smb2_ok = Smb2.parse_session_setup_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &ss1);
    if (!smb2_ok || !ss1.sec_buf)
    {
        return SMB_ERR_PROTOCOL;
    }
    const embed_u8 *chal_tok = EMBED_NULL;
    embed_word chal_len = 0;
    embed_bool spnego_ok = Spnego.parse_response(work, ss1.sec_buf, ss1.sec_buf_len, &chal_tok, &chal_len);
    if (!spnego_ok)
    {
        return SMB_ERR_PROTOCOL;
    }
    NtlmChallenge ch;
    embed_bool ntlmssp_ok = Ntlmssp.parse_challenge(work, chal_tok, chal_len, &ch);
    if (!ntlmssp_ok)
    {
        return SMB_ERR_PROTOCOL;
    }

    // 3. Compute the NTLMv2 response and build the AUTHENTICATE with a MIC (MS-NLMP §3.1.5.1.2).
    embed_bool ntlm_ok = (embed_bool)(Ntlm.nt_hash(work, cfg->pass, keys->nt_hash) &&
                                      Ntlm.ntowfv2(work, keys->nt_hash, cfg->user, domain, keys->owf));
    if (!ntlm_ok)
    {
        return SMB_ERR_OVERFLOW;
    }
    embed_u8 cli_chal[8];
    embed_u8 ts[8];
    RngV.fill_args.out = cli_chal;
    RngV.fill_args.len = 8;
    Rng.fill(protocore_rng_span());
    find_av_timestamp(ch.target_info, ch.target_info_len, ts);
    // Set the MsvAvFlags "MIC provided" bit in the target-info that the NTLMv2 response covers. Thus a server that
    // enforces the MIC accepts it, and verifies the digest attached below.
    embed_word ntlm_n = Ntlm.set_mic_flag(work, ch.target_info, ch.target_info_len, SMB_CLIENT_CTX(work)->ti,
                                          EMBED_SIZEOF(SMB_CLIENT_CTX(work)->ti));
    embed_word ti_len = ntlm_n;
    if (!ti_len)
    {
        // The new list has one pair more, of eight octets. A list that has the room for it is malformed.
        return ch.target_info_len + 8u > EMBED_SIZEOF(SMB_CLIENT_CTX(work)->ti) ? SMB_ERR_OVERFLOW : SMB_ERR_PROTOCOL;
    }
    ntlm_n =
        Ntlm.v2_response(work, keys->owf, ch.server_challenge, cli_chal, ts, SMB_CLIENT_CTX(work)->ti, ti_len,
                         SMB_CLIENT_CTX(work)->nt_resp, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->nt_resp), keys->session);
    embed_word nt_len = ntlm_n;
    if (!nt_len)
    {
        return SMB_ERR_OVERFLOW;
    }
    ntlmssp_n = Ntlmssp.build_authenticate(
        work, SMB_CLIENT_CTX(work)->ntauth, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->ntauth), EMBED_NULL, 0,
        SMB_CLIENT_CTX(work)->nt_resp, nt_len, domain, cfg->user, cfg->workstation, ch.flags, EMBED_TRUE);
    embed_word ntauth_n = ntlmssp_n;
    if (!ntauth_n)
    {
        return SMB_ERR_OVERFLOW;
    }
    // MIC = HMAC-MD5(session key, NEGOTIATE || CHALLENGE || AUTHENTICATE); write it into the zeroed field.
    embed_u8 mic[PROTOCORE_NTLMSSP_MIC_LEN] = {0};
    Ntlm.mic(work, keys->session, ntneg, ntneg_n, chal_tok, chal_len, SMB_CLIENT_CTX(work)->ntauth, ntauth_n, mic);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SMB_CLIENT_CTX(work)->ntauth + PROTOCORE_NTLMSSP_MIC_OFFSET, .src = mic,
               .bytes = PROTOCORE_NTLMSSP_MIC_LEN);
    spnego_n = Spnego.wrap_authenticate(work, SMB_CLIENT_CTX(work)->ntauth, ntauth_n, SMB_CLIENT_CTX(work)->sp2,
                                        EMBED_SIZEOF(SMB_CLIENT_CTX(work)->sp2));
    embed_word sp2_n = spnego_n;
    if (!sp2_n)
    {
        return SMB_ERR_OVERFLOW;
    }

    // 4. SESSION_SETUP round 2 (echo the server SessionId). This request completes authentication.
    // The engine folds it into the preauth chain with no signature. The final chain value derives
    // the SMB 3.x signature key.
    smb2_n = Smb2.build_session_setup(work, SMB_CLIENT_CTX(work)->tx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4, 2,
                                      *session_id, SMB2_NEGOTIATE_SIGNING_ENABLED, SMB_CLIENT_CTX(work)->sp2, sp2_n);
    mlen = smb2_n;
    Smb2.preauth_update(work, SMB_CLIENT_CTX(work)->crypto_work, preauth, SMB_CLIENT_CTX(work)->tx + 4,
                        mlen); // fold request 2 -> the key-derivation hash is now final

    // Select the session signer from the negotiated dialect. SMB 3.x (>= 3.0) signs with AES-CMAC over the
    // SP800-108-derived key (3.1.1 mixes in the preauth hash). SMB 2.x signs with HMAC-SHA256 over the NTLMv2 session
    // key.
    //
    // For SMB 2.x, this engine signs request 2 with that key. Thus a 2.x server that requires signatures accepts it.
    // SMB 3.x leaves request 2 with no signature. The derived key signs from TREE_CONNECT onward, as Windows, Samba and
    // impacket do.
    const Smb2SignAlgo algo =
        dialect >= (embed_u16)SMB2_DIALECT_0300 ? SMB2_SIGN_ALGO_AES_CMAC : SMB2_SIGN_ALGO_HMAC_SHA256;
    const embed_bool is_311 = (embed_bool)(dialect == (embed_u16)SMB2_DIALECT_0311);
    if (algo == SMB2_SIGN_ALGO_AES_CMAC)
    {
        // Only 3.1.1 reads the preauth hash. A full secure pool gives no key, and the open ends.
        if (!Smb2.derive_signing_key(work, keys->session, dialect, preauth->hash, keys->sign))
        {
            return SMB_ERR_OVERFLOW;
        }
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = keys->sign, .src = keys->session, .bytes = EMBED_SIZEOF(keys->sign));
        if (want_signing)
        {
            Smb2.sign(work, SMB_CLIENT_CTX(work)->crypto_work, keys->session, SMB_CLIENT_CTX(work)->tx + 4, mlen);
        }
    }

    rl = smb_round_trip(work, send, recv, ctx, mlen, EMBED_NULL, EMBED_NULL, &rt);
    if (rl < 0)
    {
        return rt;
    }
    Smb2Header h2;
    smb2_ok = Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &h2);
    if (!smb2_ok)
    {
        return SMB_ERR_PROTOCOL;
    }
    if (h2.status != SMB2_STATUS_SUCCESS)
    {
        return SMB_ERR_AUTH;
    }
    // A GUEST or anonymous (EMBED_NULL) session never has a signature, also when the negotiation agreed on signatures
    // (MS-SMB2 §3.2.5.3.1).
    Smb2SessionSetupResp ss2;
    smb2_ok = Smb2.parse_session_setup_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &ss2);
    if (!smb2_ok)
    {
        return SMB_ERR_PROTOCOL;
    }
    const embed_bool guest_or_null =
        (embed_bool)((ss2.session_flags & (SMB2_SESSION_FLAG_IS_GUEST | SMB2_SESSION_FLAG_IS_NULL)) != 0);
    sign->algo = algo;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sign->key, .src = keys->sign, .bytes = EMBED_SIZEOF(sign->key));
    // MS-SMB2 sec 3.2.5.3.1: the last response of a 3.1.1 server has a signature. Its key comes from the hash over
    // all messages before it. Thus a change to one of them on the way shows here.
    if (is_311 && !guest_or_null && !smb_check_sign(work, sign, SMB_CLIENT_CTX(work)->rx, (embed_word)rl))
    {
        return SMB_ERR_PROTOCOL;
    }
    // Sec 3.2.4.2.4: a 3.1.1 client signs its TREE_CONNECT also where the server does not require signatures. A
    // server ends the connection without it (sec 3.3.5.7).
    sign->active = (embed_bool)((want_signing || is_311) && !guest_or_null);

    // SMB 3.1.1 transport encryption: derive the C2S/S2C cipher keys if the server negotiated a cipher (3.1.1 only,
    // non-guest), sized by the cipher (16 for -128, 32 for -256). A server that requires encryption globally
    // flags the session encrypt-required; a share can also require it (checked at TREE_CONNECT). But a share
    // that requires encryption rejects the unencrypted TREE_CONNECT before it can advertise the share flag. Thus
    // a caller that wants such a share sets cfg->encrypt to force encryption on from TREE_CONNECT (client-forced,
    // like smbclient -e; MS-SMB2 §3.2.4.1.5). Otherwise the keys sit ready (available) but inactive.
    crypt->active = EMBED_FALSE;
    crypt->available = EMBED_FALSE;
    crypt->cipher = 0;
    crypt->session_id = *session_id;
    crypt->nonce = 0;
    const embed_word cipher_key_len = protocore_smb2_cipher_key_len(cipher);
    if (cipher_key_len != 0 && !guest_or_null)
    {
        smb2_ok = Smb2.derive_encryption_keys(work, keys->session, dialect, preauth->hash, cipher_key_len, crypt->c2s,
                                              crypt->s2c);
        if (!smb2_ok)
        {
            return SMB_ERR_OVERFLOW;
        }
        crypt->available = EMBED_TRUE;
        crypt->cipher = cipher;
        crypt->active = (embed_bool)((ss2.session_flags & SMB2_SESSION_FLAG_ENCRYPT_DATA) || cfg->encrypt);
    }
    // The caller asked for encryption, and this session has none. The data of the caller does not go out in the clear.
    if (cfg->encrypt && !crypt->active)
    {
        return SMB_ERR_PROTOCOL;
    }
    return SMB_OK;
}

// Steps 2 to 4 with a cell of the secure pool for the keys. SMB_ERR_OVERFLOW when the pool is full.
static SmbResult smb_session_setup(embed_u8 *work, const SmbConfig *cfg, const char *domain, embed_bool want_signing,
                                   embed_u16 dialect, embed_u16 cipher, SmbPreauth *preauth, SmbSendFn send,
                                   SmbRecvFn recv, void *ctx, embed_u64 *session_id, SmbSign *sign, SmbCrypt *crypt)
{
    // Explicit cast gives the cell its type. The pool aligns each cell for every type.
    SmbSetupKeys *const keys = (SmbSetupKeys *)protocore_secure_guard()->temporary_buf_alloc(EMBED_SIZEOF(SmbSetupKeys),
                                                                                             protocore_secure_owner());
    if (keys == EMBED_NULL)
    {
        return SMB_ERR_OVERFLOW;
    }
    const SmbResult result = smb_session_login(work, keys, cfg, domain, want_signing, dialect, cipher, preauth, send,
                                               recv, ctx, session_id, sign, crypt);
    protocore_secure_guard()->buf_release(keys, protocore_secure_owner());
    return result;
}

// Step 5 - TREE_CONNECT to \\server\share. Fills *tree_id.
static SmbResult smb_tree_connect(embed_u8 *work, const SmbConfig *cfg, embed_u64 session_id, const SmbSign *sign,
                                  SmbSendFn send, SmbRecvFn recv, void *ctx, embed_u32 *tree_id, SmbCrypt *crypt)
{
    embed_word utf16_n =
        utf16le(work, cfg->share, SMB_CLIENT_CTX(work)->utf16, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->utf16));
    if (!utf16_n)
    {
        return SMB_ERR_OVERFLOW;
    }
    embed_word smb2_n =
        Smb2.build_tree_connect(work, SMB_CLIENT_CTX(work)->tx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4, 3,
                                session_id, SMB_CLIENT_CTX(work)->utf16, utf16_n);
    embed_word mlen = smb2_n;
    SmbResult rt = SMB_ERR_IO;
    int rl = smb_round_trip(work, send, recv, ctx, mlen, sign, crypt, &rt);
    if (rl < 0)
    {
        return rt;
    }
    Smb2Header h3;
    Smb2TreeConnectResp tc;
    embed_bool smb2_ok = Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &h3);
    if (!smb2_ok || h3.status != SMB2_STATUS_SUCCESS)
    {
        return SMB_ERR_PROTOCOL;
    }
    smb2_ok = Smb2.parse_tree_connect_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &tc);
    if (!smb2_ok)
    {
        return SMB_ERR_PROTOCOL;
    }
    *tree_id = h3.tree_id;
    // A share with the encrypt-data flag turns encryption on for all data from CREATE onward (MS-SMB2 §3.2.5.5). The
    // cipher keys must come from the session setup.
    if (crypt->available && (tc.share_flags & SMB2_SHAREFLAG_ENCRYPT_DATA))
    {
        crypt->active = EMBED_TRUE;
    }
    return SMB_OK;
}

// Step 6 - CREATE (open) the file; fills the handle h on success.
static SmbResult smb_create(embed_u8 *work, const SmbConfig *cfg, SmbHandle *h, embed_u64 session_id, embed_u32 tree_id,
                            const SmbSign *sign, SmbCrypt *crypt, SmbSendFn send, SmbRecvFn recv, void *ctx)
{
    embed_word utf16_n =
        utf16le(work, cfg->path, SMB_CLIENT_CTX(work)->utf16, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->utf16));
    if (!utf16_n)
    {
        return SMB_ERR_OVERFLOW;
    }
    embed_word smb2_n =
        Smb2.build_create(work, SMB_CLIENT_CTX(work)->tx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4, 4, session_id,
                          tree_id, cfg->desired_access, SMB2_FILE_SHARE_READ | SMB2_FILE_SHARE_WRITE, cfg->disposition,
                          SMB2_FILE_NON_DIRECTORY_FILE, SMB_CLIENT_CTX(work)->utf16, utf16_n);
    embed_word mlen = smb2_n;
    SmbResult rt = SMB_ERR_IO;
    int rl = smb_round_trip(work, send, recv, ctx, mlen, sign, crypt, &rt);
    if (rl < 0)
    {
        return rt;
    }
    Smb2Header h4;
    Smb2CreateResp cr;
    embed_bool smb2_ok = Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &h4);
    if (!smb2_ok || h4.status != SMB2_STATUS_SUCCESS)
    {
        return SMB_ERR_PROTOCOL;
    }
    smb2_ok = Smb2.parse_create_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &cr);
    if (!smb2_ok)
    {
        return SMB_ERR_PROTOCOL;
    }
    h->session_id = session_id;
    h->tree_id = tree_id;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h->file_id, .src = cr.file_id, .bytes = 16);
    h->file_size = cr.end_of_file;
    h->next_message_id = 5;
    h->signing_active = sign->active;
    h->signing_algo = sign->algo;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h->signing_key, .src = sign->key, .bytes = EMBED_SIZEOF(h->signing_key));
    // Carry the encryption state onto the handle. Thus read/write/close encrypt with the same keys, and the nonce
    // continues. The counter must not start again, or a nonce repeats under the same key.
    h->encrypt_active = crypt->active;
    h->enc_cipher = crypt->cipher;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h->enc_c2s, .src = crypt->c2s, .bytes = EMBED_SIZEOF(h->enc_c2s));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h->enc_s2c, .src = crypt->s2c, .bytes = EMBED_SIZEOF(h->enc_s2c));
    h->enc_nonce = crypt->nonce;
    return SMB_OK;
}

// Moves pref to the front of the cipher offer, and keeps the order of the others. An offer without pref stays as it is.
static void cipher_to_front(embed_u16 *offer, embed_u16 pref)
{
    embed_word i = 1;
    while (i < PROTOCORE_SMB2_MAX_OFFER_CIPHERS && offer[i] != pref)
    {
        i++;
    }
    if (i == PROTOCORE_SMB2_MAX_OFFER_CIPHERS)
    {
        return;
    }
    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = offer + 1, .src = offer, .bytes = i * EMBED_SIZEOF(offer[0]));
    offer[0] = pref;
}

SmbResult protocore_smb_client_smb_open(embed_u8 *work, const SmbConfig *cfg, SmbHandle *h, SmbSendFn send,
                                        SmbRecvFn recv, void *ctx)
{
    if (!cfg || !h || !send || !recv || !cfg->user || !cfg->pass || !cfg->share || !cfg->path ||
        !smb_texts_ok(work, cfg))
    {
        return SMB_ERR_ARG;
    }

    const char *domain = cfg->domain ? cfg->domain : "";

    // Offer all four SMB 3.1.1 ciphers in preference order, because a server selects the first that it supports. When
    // cfg-> cipher_pref has a value, the call moves it to the front. Thus a caller can pin a specific cipher, for
    // example to test each one against a real server.
    embed_u16 offer[PROTOCORE_SMB2_MAX_OFFER_CIPHERS] = {SMB2_ENCRYPTION_AES128_GCM, SMB2_ENCRYPTION_AES256_GCM,
                                                         SMB2_ENCRYPTION_AES128_CCM, SMB2_ENCRYPTION_AES256_CCM};
    if (cfg->cipher_pref != 0 && protocore_smb2_cipher_key_len(cfg->cipher_pref) != 0)
    {
        cipher_to_front(offer, cfg->cipher_pref);
    }

    embed_u16 sec_mode = 0;
    embed_u16 dialect = 0;
    embed_u16 cipher = 0;
    SmbPreauth preauth;
    SmbResult r = smb_negotiate(work, send, recv, ctx, &sec_mode, &dialect, &cipher, &preauth, offer,
                                PROTOCORE_SMB2_MAX_OFFER_CIPHERS);
    if (r != SMB_OK)
    {
        return r;
    }
    // The client advertises SIGNING_ENABLED. Thus a session below SMB 3.1.1 has a signature when the server requires
    // it.
    embed_bool want_signing = (sec_mode & SMB2_NEGOTIATE_SIGNING_REQUIRED) != 0;

    SmbSign sign = {EMBED_FALSE, SMB2_SIGN_ALGO_HMAC_SHA256, {0}};
    SmbCrypt crypt = {EMBED_FALSE, EMBED_FALSE, 0, {0}, {0}, 0, 0};
    embed_u64 session_id = 0;
    r = smb_session_setup(work, cfg, domain, want_signing, dialect, cipher, &preauth, send, recv, ctx, &session_id,
                          &sign, &crypt);
    if (r != SMB_OK)
    {
        return r;
    }

    embed_u32 tree_id = 0;
    r = smb_tree_connect(work, cfg, session_id, &sign, send, recv, ctx, &tree_id, &crypt);
    if (r != SMB_OK)
    {
        return r;
    }

    return smb_create(work, cfg, h, session_id, tree_id, &sign, &crypt, send, recv, ctx);
}

SmbResult protocore_smb_client_smb_close(embed_u8 *work, SmbHandle *h, SmbSendFn send, SmbRecvFn recv, void *ctx)
{
    if (!h || !send || !recv)
    {
        return SMB_ERR_ARG;
    }
    embed_word smb2_n = Smb2.build_close(work, SMB_CLIENT_CTX(work)->tx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4,
                                         h->next_message_id, h->session_id, h->tree_id, h->file_id);
    embed_word mlen = smb2_n;
    SmbSign sign = {h->signing_active, h->signing_algo, {0}};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sign.key, .src = h->signing_key, .bytes = EMBED_SIZEOF(sign.key));
    SmbCrypt crypt = {h->encrypt_active, h->encrypt_active, h->enc_cipher, {0}, {0}, h->session_id, h->enc_nonce};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = crypt.c2s, .src = h->enc_c2s, .bytes = EMBED_SIZEOF(crypt.c2s));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = crypt.s2c, .src = h->enc_s2c, .bytes = EMBED_SIZEOF(crypt.s2c));
    SmbResult rt = SMB_ERR_IO;
    int rl = smb_round_trip(work, send, recv, ctx, mlen, &sign, &crypt, &rt);
    h->enc_nonce = crypt.nonce; // persist the advanced nonce (must never repeat under the same key)
    if (rl < 0)
    {
        return rt;
    }
    Smb2Header hd;
    Smb2CloseResp cl;
    embed_bool smb2_ok = Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &hd);
    if (!smb2_ok || hd.status != SMB2_STATUS_SUCCESS)
    {
        return SMB_ERR_PROTOCOL;
    }
    smb2_ok = Smb2.parse_close_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &cl);
    if (!smb2_ok)
    {
        return SMB_ERR_PROTOCOL;
    }
    h->next_message_id++;
    return SMB_OK;
}

SmbResult protocore_smb_client_smb_read(embed_u8 *work, SmbHandle *h, embed_u64 offset, embed_u8 *out, embed_word cap,
                                        embed_word *out_len, SmbSendFn send, SmbRecvFn recv, void *ctx)
{
    if (!h || !out || !out_len || !send || !recv)
    {
        return SMB_ERR_ARG;
    }
    *out_len = 0;
    SmbSign sign = {h->signing_active, h->signing_algo, {0}};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sign.key, .src = h->signing_key, .bytes = EMBED_SIZEOF(sign.key));
    SmbCrypt crypt = {h->encrypt_active, h->encrypt_active, h->enc_cipher, {0}, {0}, h->session_id, h->enc_nonce};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = crypt.c2s, .src = h->enc_c2s, .bytes = EMBED_SIZEOF(crypt.c2s));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = crypt.s2c, .src = h->enc_s2c, .bytes = EMBED_SIZEOF(crypt.s2c));
    // Room for the header and the READ response body, and for the TRANSFORM_HEADER of an encrypted response.
    const embed_word chunk_max =
        PROTOCORE_SMB_BUF - 96 - (h->encrypt_active ? (embed_word)PROTOCORE_SMB2_TRANSFORM_HDR_LEN : 0u);
    embed_word total = 0;
    embed_bool short_read = EMBED_FALSE;
    while (total < cap && !short_read)
    {
        embed_word want = cap - total;
        if (want > chunk_max)
        {
            want = chunk_max;
        }
        embed_word smb2_n =
            Smb2.build_read(work, SMB_CLIENT_CTX(work)->tx + 4, EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4,
                            h->next_message_id, h->session_id, h->tree_id, h->file_id, (embed_u32)want, offset + total);
        embed_word mlen = smb2_n;
        SmbResult rt = SMB_ERR_IO;
        int rl = smb_round_trip(work, send, recv, ctx, mlen, &sign, &crypt, &rt);
        h->enc_nonce = crypt.nonce; // persist immediately so the nonce never repeats, even on an error return
        if (rl < 0)
        {
            return rt;
        }
        Smb2Header hd;
        embed_bool smb2_ok = Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &hd);
        if (!smb2_ok)
        {
            return SMB_ERR_PROTOCOL;
        }
        h->next_message_id++;
        if (hd.status == SMB2_STATUS_END_OF_FILE)
        {
            break;
        }
        if (hd.status != SMB2_STATUS_SUCCESS)
        {
            return SMB_ERR_PROTOCOL;
        }
        Smb2ReadResp r;
        smb2_ok = Smb2.parse_read_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &r);
        if (!smb2_ok || r.data_len > want)
        {
            return SMB_ERR_PROTOCOL;
        }
        if (r.data_len > 0)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + total, .src = r.data, .bytes = r.data_len);
            total += r.data_len;
        }
        // A short read, an empty one among them, means the end of the file.
        short_read = r.data_len < want;
    }
    *out_len = total;
    return SMB_OK;
}

SmbResult protocore_smb_client_smb_write(embed_u8 *work, SmbHandle *h, embed_u64 offset, const embed_u8 *data,
                                         embed_word len, embed_word *written, SmbSendFn send, SmbRecvFn recv, void *ctx)
{
    SmbResult value = 0;
    if (!h || !data || !written || !send || !recv)
    {
        return SMB_ERR_ARG;
    }
    *written = 0;
    SmbSign sign = {h->signing_active, h->signing_algo, {0}};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sign.key, .src = h->signing_key, .bytes = EMBED_SIZEOF(sign.key));
    SmbCrypt crypt = {h->encrypt_active, h->encrypt_active, h->enc_cipher, {0}, {0}, h->session_id, h->enc_nonce};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = crypt.c2s, .src = h->enc_c2s, .bytes = EMBED_SIZEOF(crypt.c2s));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = crypt.s2c, .src = h->enc_s2c, .bytes = EMBED_SIZEOF(crypt.s2c));
    // Room for the header and the WRITE request body, and for the TRANSFORM_HEADER of an encrypted request.
    const embed_word chunk_max =
        PROTOCORE_SMB_BUF - 128 - (h->encrypt_active ? (embed_word)PROTOCORE_SMB2_TRANSFORM_HDR_LEN : 0u);
    embed_word total = 0;
    while (total < len)
    {
        embed_word want = len - total;
        if (want > chunk_max)
        {
            want = chunk_max;
        }
        embed_word smb2_n = Smb2.build_write(work, SMB_CLIENT_CTX(work)->tx + 4,
                                             EMBED_SIZEOF(SMB_CLIENT_CTX(work)->tx) - 4, h->next_message_id,
                                             h->session_id, h->tree_id, h->file_id, data + total, want, offset + total);
        embed_word mlen = smb2_n;
        SmbResult rt = SMB_ERR_IO;
        int rl = smb_round_trip(work, send, recv, ctx, mlen, &sign, &crypt, &rt);
        h->enc_nonce = crypt.nonce; // persist immediately so the nonce never repeats, even on an error return
        if (rl < 0)
        {
            return rt;
        }
        Smb2Header hd;
        embed_bool smb2_ok = Smb2.parse_header(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &hd);
        if (!smb2_ok)
        {
            return SMB_ERR_PROTOCOL;
        }
        h->next_message_id++;
        if (hd.status != SMB2_STATUS_SUCCESS)
        {
            return SMB_ERR_PROTOCOL;
        }
        Smb2WriteResp w;
        smb2_ok = Smb2.parse_write_response(work, SMB_CLIENT_CTX(work)->rx, (embed_word)rl, &w);
        if (!smb2_ok || w.count == 0 || w.count > want)
        {
            value = SMB_ERR_PROTOCOL; // no progress or a bogus count
            return value;
        }
        total += w.count;
    }
    if (offset + total > h->file_size)
    {
        h->file_size = offset + total;
    }
    *written = total;
    return SMB_OK;
}

#endif // PROTOCORE_ENABLE_SMB
