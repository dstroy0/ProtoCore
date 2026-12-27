// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_crypto.c
 * @brief The USM transforms - implementation. See snmp_crypto.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SNMP_V3

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/net/snmp/snmp_crypto/snmp_crypto.h"

#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero: the wipe the compiler cannot drop
#include "src/crypto/cipher/aes.h"         // aes: the cipher of RFC 3826
#include "src/sha256.h"                    // sha256: the digest of RFC 7860

EMBED_BEGIN_DECLS

EMBED_STATIC_ASSERT(IDEMIP_AES128_WORK_BYTES <= PROTOCORE_SNMP_USM_WORK,
                    "PROTOCORE_SNMP_USM_WORK must span the working set of the cipher");

// The scan for the password's end stops here. Thus a password that carries no terminator cannot be
// read past. The derivation repeats whatever it finds. Thus a shorter password is not rejected.
#define PROTOCORE_SNMP_USM_PASS_MAX 256

// The password-to-key input length: RFC 7860 sec 9.3 repeats the password to 1,048,576 octets.
#define PROTOCORE_SNMP_USM_EXPAND_LEN 1048576u

// ---------------------------------------------------------------------------
// Key localization (RFC 3414 sec 2.6, derivation per RFC 7860 sec 9.3)
// ---------------------------------------------------------------------------

// Ku = H( password repeated to 1,048,576 octets ), then Kul = H( Ku || snmpEngineID || Ku ), with
// H = SHA-256. An empty password yields an all-zero key and reports false.
void protocore_snmp_crypto_localize_key(const uint8_t *work)
{
    (void)work;
    const char *password = SnmpCryptoV.key.password;
    uint8_t *key_out = SnmpCryptoV.key.out;
    embed_word pwlen =
        password ? EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = password, .cap = PROTOCORE_SNMP_USM_PASS_MAX) : 0;
    if (pwlen == 0 || key_out == NULL)
    {
        if (key_out != NULL)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = key_out, .val = 0, .bytes = SNMP_USM_KEY_LEN);
        }
        SnmpCryptoV.ok = EMBED_FALSE;
        return;
    }

    uint8_t *const sha = SnmpCryptoV.work;
    sha256.begin(sha);
    uint8_t block[64];
    embed_word pw_index = 0;
    uint32_t count = 0;
    while (count < PROTOCORE_SNMP_USM_EXPAND_LEN)
    {
        for (int i = 0; i < 64; i++)
        {
            block[i] = (uint8_t)password[pw_index];
            pw_index = (pw_index + 1) % pwlen;
        }
        sha256.take(sha, block, 64);
        count += 64;
    }
    uint8_t ku[SNMP_USM_KEY_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ku, .at = sha256.finish(sha), .size = sizeof(ku));

    sha256.begin(sha);
    sha256.take(sha, ku, SNMP_USM_KEY_LEN);
    sha256.take(sha, SnmpCryptoV.key.engine_id, SnmpCryptoV.key.engine_id_len);
    sha256.take(sha, ku, SNMP_USM_KEY_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = key_out, .at = sha256.finish(sha),
               .size = (embed_word)SNMP_USM_KEY_LEN);

    mmgr_buf_zero(ku, sizeof(ku));
    mmgr_buf_zero(block, sizeof(block));
    SnmpCryptoV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// CFB128 mode (NIST SP 800-38A) over AES-128, the usmAesCfb128Protocol transform of RFC 3826.
// ---------------------------------------------------------------------------

// CFB128: each block of input is XORed with the cipher applied to the feedback register, and the
// ciphertext block becomes the next feedback. A trailing partial block takes as many keystream
// octets as it has and ends the walk.
void protocore_snmp_crypto_aes_cfb128(const uint8_t *work)
{
    (void)work;
    const uint8_t *in = SnmpCryptoV.priv.in;
    uint8_t *out = SnmpCryptoV.priv.out;
    const embed_word len = SnmpCryptoV.priv.len;
    const embed_bool encrypt = SnmpCryptoV.priv.encrypt;
    if (SnmpCryptoV.work == NULL || SnmpCryptoV.priv.key == NULL || SnmpCryptoV.priv.iv == NULL || in == NULL ||
        out == NULL)
    {
        SnmpCryptoV.ok = EMBED_FALSE;
        return;
    }

    uint8_t *const cipher_work = SnmpCryptoV.work;
    (void)aes.key(cipher_work, SnmpCryptoV.priv.key, IDEMIP_AES128_KEY_LEN); // the length is right
    uint8_t fb[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fb, .src = SnmpCryptoV.priv.iv, .bytes = 16);
    uint8_t ks[16];

    embed_word off = 0;
    while (off < len)
    {
        aes.encrypt(cipher_work, fb, ks, 1u);
        embed_word bl = len - off;
        if (bl > 16)
        {
            bl = 16;
        }
        // The ciphertext block is captured before the XOR writes over it. Thus out may be in.
        uint8_t cipher[16];
        if (encrypt)
        {
            for (embed_word j = 0; j < bl; j++)
            {
                out[off + j] = in[off + j] ^ ks[j];
                cipher[j] = out[off + j];
            }
        }
        else
        {
            for (embed_word j = 0; j < bl; j++)
            {
                cipher[j] = in[off + j];
                out[off + j] = in[off + j] ^ ks[j];
            }
        }
        if (bl == 16)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fb, .src = cipher, .bytes = 16);
        }
        off += bl;
    }

    mmgr_buf_zero(cipher_work, IDEMIP_AES128_WORK_BYTES);
    mmgr_buf_zero(ks, sizeof(ks));
    mmgr_buf_zero(fb, sizeof(fb));
    SnmpCryptoV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SnmpCryptoVars SnmpCryptoV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP_V3
