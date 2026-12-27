// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_crypto_reset.h
 * @brief The resets of the sibling blocks that keep the SHA and the AES accelerator in reset.
 *
 * The DS block signs with AES, SHA and RSA, and its reset also has those three. The resets of the HMAC and ECDSA blocks
 * have SHA. One die has a parent reset over all of them. A software restart can leave the clock of SHA on and one of
 * these resets on. The block then ends each operation at once, and gives zeros. Thus a driver looks at each of these
 * resets before it uses its block, and not at the clock alone.
 *
 * The board profile of a die states each reset that the die has. A die without a block has no name for it here.
 */

#ifndef PROTOCORE_ESP_CRYPTO_RESET_H
#define PROTOCORE_ESP_CRYPTO_RESET_H

#include "protocore_config.h" // the entry point: the resets of the board profile

EMBED_BEGIN_DECLS

// The one register access. The headers of the accelerators state the same pair.
#ifndef PROTOCORE_HW_RD
#define PROTOCORE_HW_RD(a) (*(volatile const embed_u32 *)(embed_address)(a))
#endif
#ifndef PROTOCORE_HW_WR
#define PROTOCORE_HW_WR(a, v) ((*(volatile embed_u32 *)(embed_address)(a)) = (embed_u32)(v))
#endif

#ifndef PROTOCORE_HMAC_RST_BIT
#define PROTOCORE_HMAC_RST_REG 0u
#define PROTOCORE_HMAC_RST_BIT 0u
#endif
#ifndef PROTOCORE_ECDSA_RST_BIT
#define PROTOCORE_ECDSA_RST_REG 0u
#define PROTOCORE_ECDSA_RST_BIT 0u
#endif
#ifndef PROTOCORE_CRYPTO_RST_BIT
#define PROTOCORE_CRYPTO_RST_REG 0u
#define PROTOCORE_CRYPTO_RST_BIT 0u
#endif

/** @brief EMBED_TRUE while the reset @p bit of the register @p reg is on. A bit of 0 is no reset. */
static inline embed_bool protocore_hw_in_reset(embed_u32 reg, embed_u32 bit)
{
    return (embed_bool)(bit != 0u && (PROTOCORE_HW_RD(reg) & bit) != 0u);
}

/** @brief Ends the reset @p bit of the register @p reg. The caller has the lock of periph_rcc_enter. */
static inline void protocore_hw_end_reset(embed_u32 reg, embed_u32 bit)
{
    if (protocore_hw_in_reset(reg, bit))
    {
        PROTOCORE_HW_WR(reg, PROTOCORE_HW_RD(reg) & ~bit);
    }
}

/** @brief EMBED_TRUE while a sibling block keeps AES in reset. */
static inline embed_bool protocore_hw_aes_on_hold(void)
{
    return (embed_bool)(protocore_hw_in_reset(PROTOCORE_DS_RST_REG, PROTOCORE_DS_RST_BIT) ||
                        protocore_hw_in_reset(PROTOCORE_CRYPTO_RST_REG, PROTOCORE_CRYPTO_RST_BIT));
}

/** @brief Ends each reset of a sibling block that keeps AES in reset. The caller has the lock of periph_rcc_enter. */
static inline void protocore_hw_aes_end_hold(void)
{
    protocore_hw_end_reset(PROTOCORE_CRYPTO_RST_REG, PROTOCORE_CRYPTO_RST_BIT);
    protocore_hw_end_reset(PROTOCORE_DS_RST_REG, PROTOCORE_DS_RST_BIT);
}

/** @brief EMBED_TRUE while a sibling block keeps SHA in reset. */
static inline embed_bool protocore_hw_sha_on_hold(void)
{
    return (embed_bool)(protocore_hw_aes_on_hold() ||
                        protocore_hw_in_reset(PROTOCORE_HMAC_RST_REG, PROTOCORE_HMAC_RST_BIT) ||
                        protocore_hw_in_reset(PROTOCORE_ECDSA_RST_REG, PROTOCORE_ECDSA_RST_BIT));
}

/** @brief Ends each reset of a sibling block that keeps SHA in reset. The caller has the lock of periph_rcc_enter. */
static inline void protocore_hw_sha_end_hold(void)
{
    protocore_hw_aes_end_hold();
    protocore_hw_end_reset(PROTOCORE_HMAC_RST_REG, PROTOCORE_HMAC_RST_BIT);
    protocore_hw_end_reset(PROTOCORE_ECDSA_RST_REG, PROTOCORE_ECDSA_RST_BIT);
}

EMBED_END_DECLS

#endif // PROTOCORE_ESP_CRYPTO_RESET_H
