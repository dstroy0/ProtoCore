// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Host tests for the TPM 2.0 driver (server/peripherals/tpm/tpm.h), on SPI and on I2C. The TPM is the model of
// test/core_setup/hal/host/devices/tpm_device.h.
//
// The model signs in the mu form, and it takes mu one part at a time from the sequence. The library signs the
// whole message in the pure form. Both use the deterministic variant. The driver must give the TPM the context and
// each byte of the message, once and in order. Only then are the two signatures equal byte for byte.
//
// The model also counts what a driver must not do. A driver must not move bytes past burstCount, or write bytes that
// the FIFO drops. It must not clock SPI with the chip select high, or send an SPI frame of the wrong length. It must
// not start an I2C transfer before the guard time ends. Each flow asserts that these counts stay zero.

#include "crypto/pqc/mldsa/mldsa.h"
#include "server/peripherals/tpm/tpm.h"

#include "devices/tpm_device.h"

#include <unity.h>

#define TEST_TPM_SPI_HOST 1u
#define TEST_TPM_CS_PIN 5u
#define TEST_TPM_MESSAGE_BYTES 3000u

static protocore_tpm_dev s_part;
static uint8_t s_message[TEST_TPM_MESSAGE_BYTES];
static uint8_t s_pk[PROTOCORE_MLDSA87_PK_BYTES];
static uint8_t s_pk_again[PROTOCORE_MLDSA87_PK_BYTES];
static uint8_t s_sig[PROTOCORE_MLDSA87_SIG_BYTES];
static uint8_t s_expected[PROTOCORE_MLDSA87_SIG_BYTES];
static uint8_t s_sk[PROTOCORE_MLDSA87_SK_BYTES];
static uint8_t s_pk_lib[PROTOCORE_MLDSA87_PK_BYTES];
static uint8_t s_work[PROTOCORE_MLDSA_BORROW] __attribute__((aligned(8)));
static const uint8_t s_context[] = {'f', 'i', 'r', 'm', 'w', 'a', 'r', 'e'};

static const TpmLink s_spi = {.bus = PROTOCORE_TPM_BUS_SPI, .spi_host = TEST_TPM_SPI_HOST, .cs_pin = TEST_TPM_CS_PIN};
static const TpmLink s_i2c = {.bus = PROTOCORE_TPM_BUS_I2C};

void setUp(void)
{
    protocore_bus_host_reset();
    protocore_bus_host_detach_all();
    for (uint32_t i = 0u; i < TEST_TPM_MESSAGE_BYTES; i++)
    {
        s_message[i] = (uint8_t)(i * 7u + 3u);
    }
}

void tearDown(void)
{
    protocore_bus_host_detach_all();
}

static void assert_clean_bus(void)
{
    TEST_ASSERT_EQUAL_UINT32(0u, s_part.past_burst);
    TEST_ASSERT_EQUAL_UINT32(0u, s_part.dropped);
    TEST_ASSERT_EQUAL_UINT32(0u, s_part.cs_high);
    TEST_ASSERT_EQUAL_UINT32(0u, s_part.bad_frames);
    TEST_ASSERT_EQUAL_UINT32(0u, s_part.guard_short);
}

// Begin, start, make the key, read it back, and sign the message in three parts. The signature must equal the
// pure-form signature of the library, and it must verify under the key that TPM2_ReadPublic gave.
static void sign_and_check(uint8_t set)
{
    uint8_t *const work = protocore_tpm_span();
    size_t pk_len = 0u;
    size_t sk_len = 0u;
    size_t sig_len = 0u;
    TEST_ASSERT_TRUE(MlDsa.sizes(set, &pk_len, &sk_len, &sig_len));

    TEST_ASSERT_TRUE(Tpm.startup(work));
    uint32_t key = 0u;
    size_t got = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, set, &key, s_pk, sizeof(s_pk), &got));
    TEST_ASSERT_EQUAL_size_t(pk_len, got);
    size_t again = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_public(work, key, set, s_pk_again, sizeof(s_pk_again), &again));
    TEST_ASSERT_EQUAL_size_t(pk_len, again);
    TEST_ASSERT_EQUAL_MEMORY(s_pk, s_pk_again, pk_len);

    uint32_t sequence = 0u;
    TEST_ASSERT_TRUE(Tpm.sign_begin(work, key, s_context, sizeof(s_context), &sequence));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message, 1u));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message + 1u, 1500u));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message + 1501u, TEST_TPM_MESSAGE_BYTES - 1501u));
    size_t sig_got = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_sign_end(work, sequence, key, set, s_sig, sizeof(s_sig), &sig_got));
    TEST_ASSERT_EQUAL_size_t(sig_len, sig_got);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_TPM_RC_SUCCESS, Tpm.response_code(work));

    // The key of the model is the private key of the same seed. Thus the library makes the expected signature from
    // that seed, and the public key must match too.
    const MlDsaMessage whole = {.msg = s_message,
                                .msg_len = sizeof(s_message),
                                .ctx = s_context,
                                .ctx_len = sizeof(s_context),
                                .form = PROTOCORE_MLDSA_PURE};
    TEST_ASSERT_TRUE(MlDsa.verify(s_work, set, s_pk, pk_len, &whole, s_sig, sig_got));
    const protocore_tpm_dev_object *const object = &s_part.objects[key - PROTOCORE_TPM_DEV_OBJECT_BASE];
    TEST_ASSERT_TRUE(MlDsa.key_check(s_work, set, object->sk, s_pk_lib));
    TEST_ASSERT_EQUAL_MEMORY(s_pk, s_pk_lib, pk_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_sk, .src = object->sk, .bytes = sk_len);
    TEST_ASSERT_TRUE(MlDsa.sign_internal(s_work, set, s_sk, &whole, NULL, s_expected));
    TEST_ASSERT_EQUAL_MEMORY(s_expected, s_sig, sig_len);

    // The driver split the part of 1500 bytes at the bound of TPM2B_MAX_BUFFER.
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_TPM_BUFFER_MAX, s_part.longest_part);
    TEST_ASSERT_TRUE(Tpm.flush(work, key));
    assert_clean_bus();
}

void test_spi_signs_a_message_in_parts(void)
{
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(protocore_tpm_span(), &s_spi));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_DID_VID, Tpm.vendor(protocore_tpm_span()));
    sign_and_check(PROTOCORE_TPM_MLDSA_65);
}

// Wait states before each data phase, and a burstCount that does not divide any field. The driver must poll
// through each wait state and move no byte past burstCount.
void test_spi_wait_states_and_a_short_burst(void)
{
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    s_part.wait_states = 3u;
    s_part.burst = 7u;
    TEST_ASSERT_TRUE(Tpm.begin(protocore_tpm_span(), &s_spi));
    sign_and_check(PROTOCORE_TPM_MLDSA_44);
    TEST_ASSERT_TRUE(s_part.waits_served > 0u);
}

void test_i2c_signs_a_message_in_parts(void)
{
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_i2c(&s_part, PROTOCORE_TPM_I2C_ADDR));
    s_part.burst = 32u;
    TEST_ASSERT_TRUE(Tpm.begin(protocore_tpm_span(), &s_i2c));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_DID_VID, Tpm.vendor(protocore_tpm_span()));
    sign_and_check(PROTOCORE_TPM_MLDSA_87);
}

// A primary key comes from the seed of its hierarchy and the template. After a power cycle, the same template
// gives the same public key.
void test_the_same_template_gives_the_same_key(void)
{
    uint8_t *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    uint32_t key = 0u;
    size_t len = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, sizeof(s_pk), &len));
    protocore_tpm_dev_power_cycle(&s_part);
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    size_t again = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk_again, sizeof(s_pk_again), &again));
    TEST_ASSERT_EQUAL_size_t(len, again);
    TEST_ASSERT_EQUAL_MEMORY(s_pk, s_pk_again, len);
}

// A TPM that already started answers TPM_RC_INITIALIZE, and the driver accepts it. A TPM that did not start
// answers every other command with TPM_RC_INITIALIZE, and the driver refuses.
void test_startup_and_a_command_before_it(void)
{
    uint8_t *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_i2c(&s_part, PROTOCORE_TPM_I2C_ADDR));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_i2c));
    uint32_t key = 0u;
    size_t len = 0u;
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, sizeof(s_pk), &len));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_RC_INITIALIZE, Tpm.response_code(work));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_RC_SUCCESS, Tpm.response_code(work));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_RC_INITIALIZE, Tpm.response_code(work));
    assert_clean_bus();
}

// TPM2_SignSequenceComplete with a key other than the key of the sequence gives TPM_RC_SIGN_CONTEXT_KEY. The
// sequence stays, and a flush removes it.
void test_a_sequence_ends_only_with_its_own_key(void)
{
    uint8_t *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    uint32_t first = 0u;
    uint32_t second = 0u;
    size_t len = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &first, s_pk, sizeof(s_pk), &len));
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &second, s_pk, sizeof(s_pk), &len));
    uint32_t sequence = 0u;
    TEST_ASSERT_TRUE(Tpm.sign_begin(work, first, NULL, 0u, &sequence));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message, 10u));
    size_t sig_len = 0u;
    TEST_ASSERT_FALSE(
        Tpm.mldsa_sign_end(work, sequence, second, PROTOCORE_TPM_MLDSA_44, s_sig, sizeof(s_sig), &sig_len));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_RC_SIGN_CONTEXT_KEY, Tpm.response_code(work));
    TEST_ASSERT_TRUE(Tpm.flush(work, sequence));
    TEST_ASSERT_FALSE(Tpm.flush(work, sequence));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_RC_HANDLE, Tpm.response_code(work));
    assert_clean_bus();
}

// A refusal of the TPM ends the command, and the next command runs.
void test_a_refusal_gives_its_code(void)
{
    uint8_t *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    uint32_t key = 0u;
    size_t len = 0u;
    s_part.refuse_code = PROTOCORE_TPM_DEV_CC_CREATE_PRIMARY;
    s_part.refuse_rc = PROTOCORE_TPM_DEV_RC_OBJECT_MEMORY;
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, sizeof(s_pk), &len));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_RC_OBJECT_MEMORY, Tpm.response_code(work));
    s_part.refuse_code = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, sizeof(s_pk), &len));
    assert_clean_bus();
}

// A transfer that fails gives no response code. The driver then moves the TPM back to Idle, and the next command
// runs. The first transfer of a command is the write of commandReady.
void test_a_bus_fault_in_a_command(void)
{
    uint8_t *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    const uint32_t commands = s_part.commands;
    uint32_t key = 0u;
    size_t len = 0u;
    protocore_bus_host_fail_next(1u);
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, sizeof(s_pk), &len));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_RC_NONE, Tpm.response_code(work));
    TEST_ASSERT_EQUAL_UINT32(commands, s_part.commands);
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, sizeof(s_pk), &len));
    TEST_ASSERT_EQUAL_UINT32(commands + 1u, s_part.commands);
    assert_clean_bus();
}

// No part on the bus: no TPM answers, and begin refuses.
void test_no_tpm_on_the_bus(void)
{
    TEST_ASSERT_FALSE(Tpm.begin(protocore_tpm_span(), &s_spi));
    TEST_ASSERT_FALSE(Tpm.begin(protocore_tpm_span(), &s_i2c));
}

// The driver refuses what it cannot send, before any transfer.
void test_bad_arguments_move_nothing(void)
{
    uint8_t *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    const uint32_t before = protocore_bus_host_count();
    uint8_t long_context[PROTOCORE_TPM_CONTEXT_MAX + 1u] = {0u};
    uint32_t sequence = 0u;
    uint32_t key = 0u;
    size_t len = 0u;
    TEST_ASSERT_FALSE(Tpm.sign_begin(work, 0x80000000u, long_context, sizeof(long_context), &sequence));
    TEST_ASSERT_FALSE(Tpm.sign_feed(work, 0x80000100u, NULL, 4u));
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, 3u, &key, s_pk, sizeof(s_pk), &len));
    const TpmLink bad = {.bus = 2u};
    TEST_ASSERT_FALSE(Tpm.begin(work, &bad));
    TEST_ASSERT_EQUAL_UINT32(before, protocore_bus_host_count());
}

// A public key that does not fit the buffer of the caller is a refusal, and the TPM still ends in Idle.
void test_a_public_key_too_long_for_the_buffer(void)
{
    uint8_t *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_i2c(&s_part, PROTOCORE_TPM_I2C_ADDR));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_i2c));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    uint32_t key = 0u;
    size_t len = 0u;
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, 100u, &len));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TPM_DEV_IDLE, s_part.state);
    TEST_ASSERT_TRUE(Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_65, s_pk, sizeof(s_pk), &len));
    TEST_ASSERT_FALSE(Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_44, s_pk, sizeof(s_pk), &len));
    assert_clean_bus();
}
