// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The start of the SHA and AES accelerators of an ESP die (ports/esp/esp_sha_hal.c, esp_aes_hal.c). A software restart
// can leave the clock of an accelerator on and a reset over it. An accelerator in reset gives zeros. Thus the driver
// must end each reset that has the block, from each state of the registers.
//
// This file models the registers. The map has a reset for each sibling block that some die has.

#include "protocore_config.h"

#undef IDEMIP_SHA_ENGINE
#undef IDEMIP_AES_ENGINE
#define IDEMIP_SHA_ENGINE 1
#define IDEMIP_AES_ENGINE 1

static embed_u32 bus_read(embed_u32 reg);
static void bus_write(embed_u32 reg, embed_u32 value);
#define PROTOCORE_HW_RD(reg_) bus_read(reg_)
#define PROTOCORE_HW_WR(reg_, value_) bus_write((reg_), (value_))

// The clock register, the reset register, and the registers of the two blocks.
#define REG_CLOCK 0x100u
#define REG_RESET 0x104u
#define PROTOCORE_SHA_BASE 0x1000u
#define PROTOCORE_AES_BASE 0x2000u
#define PROTOCORE_SHA_CLK_REG REG_CLOCK
#define PROTOCORE_SHA_CLK_BIT (1u << 2)
#define PROTOCORE_SHA_RST_REG REG_RESET
#define PROTOCORE_SHA_RST_BIT (1u << 2)
#define PROTOCORE_AES_CLK_REG REG_CLOCK
#define PROTOCORE_AES_CLK_BIT (1u << 1)
#define PROTOCORE_AES_RST_REG REG_RESET
#define PROTOCORE_AES_RST_BIT (1u << 1)
#define PROTOCORE_DS_RST_REG REG_RESET
#define PROTOCORE_DS_RST_BIT (1u << 4)
#define PROTOCORE_HMAC_RST_REG REG_RESET
#define PROTOCORE_HMAC_RST_BIT (1u << 5)
#define PROTOCORE_ECDSA_RST_REG REG_RESET
#define PROTOCORE_ECDSA_RST_BIT (1u << 6)
#define PROTOCORE_CRYPTO_RST_REG REG_RESET
#define PROTOCORE_CRYPTO_RST_BIT (1u << 7)
#define OTHER_BITS 0xFFFF0000u // the bits of other blocks, which no driver may change

#include "ports/esp/esp_aes_hal.c"
#include "ports/esp/esp_sha_hal.c"

#include <unity.h>

static embed_u32 s_clock;
static embed_u32 s_reset;
static embed_u32 s_writes; // the writes to the two registers above
static int s_locks;        // the lock of the accelerators
static int s_register_locks;

static embed_u32 bus_read(embed_u32 reg)
{
    return reg == REG_CLOCK ? s_clock : reg == REG_RESET ? s_reset : 0u;
}

static void bus_write(embed_u32 reg, embed_u32 value)
{
    if (reg != REG_CLOCK && reg != REG_RESET)
    {
        return;
    }
    // Other blocks have bits in these registers. Thus each write is under the lock of the vendor.
    TEST_ASSERT_EQUAL_INT(1, s_register_locks);
    s_writes++;
    embed_u32 *const place = reg == REG_CLOCK ? &s_clock : &s_reset;
    TEST_ASSERT_EQUAL_HEX32(*place & OTHER_BITS, value & OTHER_BITS);
    *place = value;
}

void esp_crypto_sha_aes_lock_acquire(void)
{
    s_locks++;
}

void esp_crypto_sha_aes_lock_release(void)
{
    s_locks--;
}

void counted_periph_rcc_enter(void)
{
    s_register_locks++;
}

void counted_periph_rcc_exit(void)
{
    s_register_locks--;
}

void esp_system_abort(const char *text)
{
    TEST_FAIL_MESSAGE(text);
}

void setUp(void)
{
    s_locks = 0;
    s_register_locks = 0;
    s_writes = 0u;
}

void tearDown(void)
{
}

#define SHA_RESETS                                                                                                     \
    (PROTOCORE_SHA_RST_BIT | PROTOCORE_DS_RST_BIT | PROTOCORE_HMAC_RST_BIT | PROTOCORE_ECDSA_RST_BIT |                 \
     PROTOCORE_CRYPTO_RST_BIT)
#define AES_RESETS (PROTOCORE_AES_RST_BIT | PROTOCORE_DS_RST_BIT | PROTOCORE_CRYPTO_RST_BIT)

// The state that a software restart leaves on an ESP32-S3: the clock is on, and the DS and HMAC blocks are in reset.
static void test_sha_runs_after_a_software_restart(void)
{
    s_clock = OTHER_BITS | PROTOCORE_SHA_CLK_BIT;
    s_reset = OTHER_BITS | PROTOCORE_DS_RST_BIT | PROTOCORE_HMAC_RST_BIT;
    protocore_sha_hw_acquire();
    TEST_ASSERT_EQUAL_HEX32(0u, s_reset & SHA_RESETS);
    TEST_ASSERT_EQUAL_INT(1, s_locks);
    protocore_sha_hw_release();
    TEST_ASSERT_EQUAL_INT(0, s_locks);
}

static void test_each_state_gives_a_block_that_runs(void)
{
    for (embed_u32 state = 0u; state < 512u; state++)
    {
        const embed_u32 clock = OTHER_BITS | ((state & 1u) != 0u ? PROTOCORE_SHA_CLK_BIT | PROTOCORE_AES_CLK_BIT : 0u);
        const embed_u32 reset = OTHER_BITS | (state >> 1u);
        s_clock = clock;
        s_reset = reset;
        protocore_sha_hw_acquire();
        protocore_sha_hw_release();
        TEST_ASSERT_EQUAL_HEX32(PROTOCORE_SHA_CLK_BIT, s_clock & PROTOCORE_SHA_CLK_BIT);
        TEST_ASSERT_EQUAL_HEX32(0u, s_reset & SHA_RESETS);
        TEST_ASSERT_EQUAL_HEX32(reset & ~SHA_RESETS, s_reset); // no other reset changes
        s_clock = clock;
        s_reset = reset;
        protocore_aes_hw_acquire();
        protocore_aes_hw_release();
        TEST_ASSERT_EQUAL_HEX32(PROTOCORE_AES_CLK_BIT, s_clock & PROTOCORE_AES_CLK_BIT);
        TEST_ASSERT_EQUAL_HEX32(0u, s_reset & AES_RESETS);
        TEST_ASSERT_EQUAL_HEX32(reset & ~AES_RESETS, s_reset);
    }
}

// A block that runs keeps its state. Thus the next operation of this library costs no start.
static void test_a_block_that_runs_gets_no_second_start(void)
{
    s_clock = OTHER_BITS;
    s_reset = OTHER_BITS | SHA_RESETS | AES_RESETS;
    protocore_sha_hw_acquire();
    protocore_sha_hw_release();
    protocore_aes_hw_acquire();
    protocore_aes_hw_release();
    const embed_u32 writes = s_writes;
    TEST_ASSERT_GREATER_THAN_UINT32(0u, writes);
    protocore_sha_hw_acquire();
    protocore_sha_hw_release();
    protocore_aes_hw_acquire();
    protocore_aes_hw_release();
    TEST_ASSERT_EQUAL_UINT32(writes, s_writes);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sha_runs_after_a_software_restart);
    RUN_TEST(test_each_state_gives_a_block_that_runs);
    RUN_TEST(test_a_block_that_runs_gets_no_second_start);
    return UNITY_END();
}
