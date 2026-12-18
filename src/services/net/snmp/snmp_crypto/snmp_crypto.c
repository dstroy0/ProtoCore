// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "crypto/cipher/aes_sbox/aes_sbox.h"
#include "crypto/hash/sha256/sha256.h"
#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero: the wipe the compiler cannot drop

EMBED_BEGIN_DECLS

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
    size_t pwlen =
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

    uint8_t *sha;
    sha = SnmpCryptoV.work;
    Sha256.init(sha);
    uint8_t block[64];
    size_t pw_index = 0;
    uint32_t count = 0;
    while (count < PROTOCORE_SNMP_USM_EXPAND_LEN)
    {
        for (int i = 0; i < 64; i++)
        {
            block[i] = (uint8_t)password[pw_index];
            pw_index = (pw_index + 1) % pwlen;
        }
        Sha256.update(sha, block, 64);
        count += 64;
    }
    uint8_t ku[SNMP_USM_KEY_LEN];
    Sha256.final(sha, ku);

    sha = SnmpCryptoV.work;
    Sha256.init(sha);
    Sha256.update(sha, ku, SNMP_USM_KEY_LEN);
    Sha256.update(sha, SnmpCryptoV.key.engine_id, SnmpCryptoV.key.engine_id_len);
    Sha256.update(sha, ku, SNMP_USM_KEY_LEN);
    Sha256.final(sha, key_out);

    mmgr_buf_zero(ku, sizeof(ku));
    mmgr_buf_zero(block, sizeof(block));
    SnmpCryptoV.ok = EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// AES-128 block cipher (FIPS 197) and CFB128 mode (NIST SP 800-38A), the
// usmAesCfb128Protocol transform of RFC 3826. Both helpers are pure over their
// arguments and touch no module state.
// ---------------------------------------------------------------------------

static const uint8_t kRcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

// Expand a 128-bit key into 11 round keys (44 words).
static void aes128_key_schedule(const uint8_t key[16], uint8_t rk[176])
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rk, .src = key, .bytes = 16);
    for (int i = 4; i < 44; i++)
    {
        uint8_t t[4];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = t, .src = rk + (i - 1) * 4, .bytes = 4);
        if (i % 4 == 0)
        {
            uint8_t tmp = t[0]; // RotWord
            t[0] = PROTOCORE_AES_SBOX[t[1]];
            t[1] = PROTOCORE_AES_SBOX[t[2]];
            t[2] = PROTOCORE_AES_SBOX[t[3]];
            t[3] = PROTOCORE_AES_SBOX[tmp];
            t[0] ^= kRcon[i / 4 - 1];
        }
        for (int j = 0; j < 4; j++)
        {
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
        }
    }
}

// Multiply by x in GF(2^8), reducing by 0x11b.
static uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b));
}

static void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++)
    {
        s[i] = in[i] ^ rk[i];
    }

    for (int round = 1; round <= 10; round++)
    {
        // SubBytes
        for (int i = 0; i < 16; i++)
        {
            s[i] = PROTOCORE_AES_SBOX[s[i]];
        }

        // ShiftRows (state is column-major: s[r + 4c])
        uint8_t t[16];
        for (int r = 0; r < 4; r++)
        {
            for (int c = 0; c < 4; c++)
            {
                t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
            }
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s, .src = t, .bytes = 16);

        // MixColumns, skipped in the final round
        if (round != 10)
        {
            for (int c = 0; c < 4; c++)
            {
                uint8_t *col = s + 4 * c;
                uint8_t a0 = col[0];
                uint8_t a1 = col[1];
                uint8_t a2 = col[2];
                uint8_t a3 = col[3];
                col[0] = (uint8_t)(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3);
                col[1] = (uint8_t)(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3);
                col[2] = (uint8_t)(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3));
                col[3] = (uint8_t)((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
            }
        }

        // AddRoundKey
        for (int i = 0; i < 16; i++)
        {
            s[i] ^= rk[round * 16 + i];
        }
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = s, .bytes = 16);
}

// CFB128: each block of input is XORed with the cipher applied to the feedback register, and the
// ciphertext block becomes the next feedback. A trailing partial block takes as many keystream
// octets as it has and ends the walk.
void protocore_snmp_crypto_aes_cfb128(const uint8_t *work)
{
    (void)work;
    const uint8_t *in = SnmpCryptoV.priv.in;
    uint8_t *out = SnmpCryptoV.priv.out;
    const size_t len = SnmpCryptoV.priv.len;
    const embed_bool encrypt = SnmpCryptoV.priv.encrypt;
    if (SnmpCryptoV.priv.key == NULL || SnmpCryptoV.priv.iv == NULL || in == NULL || out == NULL)
    {
        SnmpCryptoV.ok = EMBED_FALSE;
        return;
    }

    uint8_t rk[176];
    aes128_key_schedule(SnmpCryptoV.priv.key, rk);
    uint8_t fb[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fb, .src = SnmpCryptoV.priv.iv, .bytes = 16);
    uint8_t ks[16];

    size_t off = 0;
    while (off < len)
    {
        aes128_encrypt_block(rk, fb, ks);
        size_t bl = len - off;
        if (bl > 16)
        {
            bl = 16;
        }
        // The ciphertext block is captured before the XOR writes over it. Thus out may be in.
        uint8_t cipher[16];
        if (encrypt)
        {
            for (size_t j = 0; j < bl; j++)
            {
                out[off + j] = in[off + j] ^ ks[j];
                cipher[j] = out[off + j];
            }
        }
        else
        {
            for (size_t j = 0; j < bl; j++)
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

    mmgr_buf_zero(rk, sizeof(rk));
    mmgr_buf_zero(ks, sizeof(ks));
    mmgr_buf_zero(fb, sizeof(fb));
    SnmpCryptoV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SnmpCryptoVars SnmpCryptoV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP_V3
