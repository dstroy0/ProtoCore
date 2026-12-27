// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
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

#include "server/peripherals/tpm/tpm.h"
#include "src/crypto/pqc/ml_dsa.h"

#include "devices/tpm_device.h"

#include <unity.h>

#define TEST_TPM_SPI_HOST 1u
#define TEST_TPM_CS_PIN 5u
#define TEST_TPM_MESSAGE_BYTES 3000u

static protocore_tpm_dev s_part;
static embed_u8 s_message[TEST_TPM_MESSAGE_BYTES];
static embed_u8 s_pk[IDEMIP_ML_DSA_87_PUBLIC_LEN];
static embed_u8 s_pk_again[IDEMIP_ML_DSA_87_PUBLIC_LEN];
static embed_u8 s_sig[IDEMIP_ML_DSA_87_SIGNATURE_LEN];
static embed_u8 s_expected[IDEMIP_ML_DSA_87_SIGNATURE_LEN];
static embed_u8 s_sk[IDEMIP_ML_DSA_87_SECRET_LEN];
static embed_u8 s_pk_lib[IDEMIP_ML_DSA_87_PUBLIC_LEN];
EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 s_work[IDEMIP_ML_DSA_WORK_BYTES];
static const embed_u8 s_context[] = {'f', 'i', 'r', 'm', 'w', 'a', 'r', 'e'};

static const TpmLink s_spi = {.bus = PROTOCORE_TPM_BUS_SPI, .spi_host = TEST_TPM_SPI_HOST, .cs_pin = TEST_TPM_CS_PIN};
static const TpmLink s_i2c = {.bus = PROTOCORE_TPM_BUS_I2C};

void setUp(void)
{
    protocore_bus_host_reset();
    protocore_bus_host_detach_all();
    for (embed_u32 i = 0u; i < TEST_TPM_MESSAGE_BYTES; i++)
    {
        s_message[i] = (embed_u8)(i * 7u + 3u);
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
static void sign_and_check(embed_u8 set)
{
    embed_u8 *const work = protocore_tpm_span();
    const MlDsaSizes *const sizes = ml_dsa.sizes(set);
    TEST_ASSERT_NOT_NULL(sizes);
    const embed_word pk_len = sizes->public_len;
    const embed_word sk_len = sizes->secret_len;
    const embed_word sig_len = sizes->signature_len;

    TEST_ASSERT_TRUE(Tpm.startup(work));
    embed_u32 key = 0u;
    embed_word got = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, set, &key, s_pk, EMBED_SIZEOF(s_pk), &got));
    TEST_ASSERT_EQUAL_size_t(pk_len, got);
    embed_word again = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_public(work, key, set, s_pk_again, EMBED_SIZEOF(s_pk_again), &again));
    TEST_ASSERT_EQUAL_size_t(pk_len, again);
    TEST_ASSERT_EQUAL_MEMORY(s_pk, s_pk_again, pk_len);

    embed_u32 sequence = 0u;
    TEST_ASSERT_TRUE(Tpm.sign_begin(work, key, s_context, EMBED_SIZEOF(s_context), &sequence));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message, 1u));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message + 1u, 1500u));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message + 1501u, TEST_TPM_MESSAGE_BYTES - 1501u));
    embed_word sig_got = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_sign_end(work, sequence, key, set, s_sig, EMBED_SIZEOF(s_sig), &sig_got));
    TEST_ASSERT_EQUAL_size_t(sig_len, sig_got);
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_TPM_RC_SUCCESS, Tpm.response_code(work));

    // The key of the model is the private key of the same seed. Thus the library makes the expected signature from
    // that seed, and the public key must match too.
    const MlDsaMessage whole = {.octets = s_message,
                                .len = EMBED_SIZEOF(s_message),
                                .context = s_context,
                                .context_len = EMBED_SIZEOF(s_context),
                                .form = IDEMIP_ML_DSA_PURE};
    TEST_ASSERT_TRUE(ml_dsa.verify(s_work, set, s_pk, pk_len, &whole, s_sig, sig_got));
    const protocore_tpm_dev_object *const object = &s_part.objects[key - PROTOCORE_TPM_DEV_OBJECT_BASE];
    TEST_ASSERT_TRUE(ml_dsa.check(s_work, set, object->sk, sk_len, s_pk_lib));
    TEST_ASSERT_EQUAL_MEMORY(s_pk, s_pk_lib, pk_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_sk, .src = object->sk, .bytes = sk_len);
    TEST_ASSERT_TRUE(ml_dsa.sign(s_work, set, protocore_tpm_dev_zeros, s_sk, sk_len, &whole, s_expected));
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
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    embed_u32 key = 0u;
    embed_word len = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    protocore_tpm_dev_power_cycle(&s_part);
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    embed_word again = 0u;
    TEST_ASSERT_TRUE(
        Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk_again, EMBED_SIZEOF(s_pk_again), &again));
    TEST_ASSERT_EQUAL_size_t(len, again);
    TEST_ASSERT_EQUAL_MEMORY(s_pk, s_pk_again, len);
}

// A TPM that already started answers TPM_RC_INITIALIZE, and the driver accepts it. A TPM that did not start
// answers every other command with TPM_RC_INITIALIZE, and the driver refuses.
void test_startup_and_a_command_before_it(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_i2c(&s_part, PROTOCORE_TPM_I2C_ADDR));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_i2c));
    embed_u32 key = 0u;
    embed_word len = 0u;
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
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
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    embed_u32 first = 0u;
    embed_u32 second = 0u;
    embed_word len = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &first, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &second, s_pk, EMBED_SIZEOF(s_pk), &len));
    embed_u32 sequence = 0u;
    TEST_ASSERT_TRUE(Tpm.sign_begin(work, first, EMBED_NULL, 0u, &sequence));
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, s_message, 10u));
    embed_word sig_len = 0u;
    TEST_ASSERT_FALSE(
        Tpm.mldsa_sign_end(work, sequence, second, PROTOCORE_TPM_MLDSA_44, s_sig, EMBED_SIZEOF(s_sig), &sig_len));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_RC_SIGN_CONTEXT_KEY, Tpm.response_code(work));
    TEST_ASSERT_TRUE(Tpm.flush(work, sequence));
    TEST_ASSERT_FALSE(Tpm.flush(work, sequence));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_RC_HANDLE, Tpm.response_code(work));
    assert_clean_bus();
}

// A refusal of the TPM ends the command, and the next command runs.
void test_a_refusal_gives_its_code(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    embed_u32 key = 0u;
    embed_word len = 0u;
    s_part.refuse_code = PROTOCORE_TPM_DEV_CC_CREATE_PRIMARY;
    s_part.refuse_rc = PROTOCORE_TPM_DEV_RC_OBJECT_MEMORY;
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_RC_OBJECT_MEMORY, Tpm.response_code(work));
    s_part.refuse_code = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    assert_clean_bus();
}

// A transfer that fails gives no response code. The driver then moves the TPM back to Idle, and the next command
// runs. The first transfer of a command is the write of commandReady.
void test_a_bus_fault_in_a_command(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    const embed_u32 commands = s_part.commands;
    embed_u32 key = 0u;
    embed_word len = 0u;
    protocore_bus_host_fail_next(1u);
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_RC_NONE, Tpm.response_code(work));
    TEST_ASSERT_EQUAL_UINT32(commands, s_part.commands);
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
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
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    const embed_u32 before = protocore_bus_host_count();
    embed_u8 long_context[PROTOCORE_TPM_CONTEXT_MAX + 1u] = {0u};
    embed_u32 sequence = 0u;
    embed_u32 key = 0u;
    embed_word len = 0u;
    TEST_ASSERT_FALSE(Tpm.sign_begin(work, 0x80000000u, long_context, EMBED_SIZEOF(long_context), &sequence));
    TEST_ASSERT_FALSE(Tpm.sign_feed(work, 0x80000100u, EMBED_NULL, 4u));
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, 3u, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    const TpmLink bad = {.bus = 2u};
    TEST_ASSERT_FALSE(Tpm.begin(work, &bad));
    TEST_ASSERT_EQUAL_UINT32(before, protocore_bus_host_count());
}

// A public key that does not fit the buffer of the caller is a refusal, and the TPM still ends in Idle.
void test_a_public_key_too_long_for_the_buffer(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_i2c(&s_part, PROTOCORE_TPM_I2C_ADDR));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_i2c));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    embed_u32 key = 0u;
    embed_word len = 0u;
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_65, &key, s_pk, 100u, &len));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_TPM_DEV_IDLE, s_part.state);
    TEST_ASSERT_TRUE(Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_65, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_FALSE(Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_44, s_pk, EMBED_SIZEOF(s_pk), &len));
    assert_clean_bus();
}

// The calls of one whole flow, in order: begin, startup, the key, its public area, and a signature of a short message
// in one part. The result is the count of calls that passed. The flow stops at the first call that fails.
#define TEST_TPM_FLOW_CALLS 8u

static embed_u32 run_the_flow(const TpmLink *link)
{
    embed_u8 *const work = protocore_tpm_span();
    embed_u32 key = 0u;
    embed_u32 sequence = 0u;
    embed_word len = 0u;
    embed_u32 passed = 0u;
    if (!Tpm.begin(work, link))
    {
        return passed;
    }
    passed++;
    if (!Tpm.startup(work))
    {
        return passed;
    }
    passed++;
    if (!Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, s_pk, EMBED_SIZEOF(s_pk), &len))
    {
        return passed;
    }
    passed++;
    if (!Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_44, s_pk_again, EMBED_SIZEOF(s_pk_again), &len))
    {
        return passed;
    }
    passed++;
    if (!Tpm.sign_begin(work, key, s_context, EMBED_SIZEOF(s_context), &sequence))
    {
        return passed;
    }
    passed++;
    if (!Tpm.sign_feed(work, sequence, s_message, 10u))
    {
        return passed;
    }
    passed++;
    if (!Tpm.mldsa_sign_end(work, sequence, key, PROTOCORE_TPM_MLDSA_44, s_sig, EMBED_SIZEOF(s_sig), &len))
    {
        return passed;
    }
    passed++;
    if (!Tpm.flush(work, key))
    {
        return passed;
    }
    passed++;
    return passed;
}

// Fail each transfer of the flow in turn, on a new part each time. A failed transfer must fail the call that made it.
// The loop ends at the first run where the failure never comes, because the flow has fewer transfers than the skip.
static void each_failed_transfer_fails_its_call(const TpmLink *link)
{
    embed_u32 skip = 0u;
    for (;;)
    {
        if (link->bus == PROTOCORE_TPM_BUS_SPI)
        {
            TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
        }
        else
        {
            TEST_ASSERT_TRUE(protocore_tpm_dev_place_i2c(&s_part, PROTOCORE_TPM_I2C_ADDR));
        }
        protocore_bus_host_reset();
        protocore_bus_host_fail_after(skip, 1u);
        const embed_u32 passed = run_the_flow(link);
        if (protocore_bus_host_fail != 0u)
        {
            TEST_ASSERT_EQUAL_UINT32(TEST_TPM_FLOW_CALLS, passed);
            break;
        }
        TEST_ASSERT_TRUE_MESSAGE(passed < TEST_TPM_FLOW_CALLS, "a failed transfer did not fail its call");
        skip++;
    }
    TEST_ASSERT_TRUE(skip > 100u);
}

void test_spi_each_failed_transfer_fails_its_call(void)
{
    each_failed_transfer_fails_its_call(&s_spi);
}

void test_i2c_each_failed_transfer_fails_its_call(void)
{
    each_failed_transfer_fails_its_call(&s_i2c);
}

// A part that never sets one bit that the driver waits for. Each wait ends at PROTOCORE_TPM_WAIT_MS, and the call
// fails. The same part then works when it sets the bit again.
void test_a_part_that_hangs_times_out(void)
{
    embed_u8 *const work = protocore_tpm_span();
    embed_u32 key = 0u;
    embed_word len = 0u;
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    s_part.access_hidden = PROTOCORE_TPM_DEV_ACCESS_ACTIVE;
    TEST_ASSERT_FALSE(Tpm.begin(work, &s_spi));
    s_part.access_hidden = 0u;
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));

    const embed_u32 hidden[] = {PROTOCORE_TPM_DEV_STS_COMMAND_READY, PROTOCORE_TPM_DEV_STS_DATA_AVAIL,
                                PROTOCORE_TPM_DEV_STS_VALID};
    for (embed_u32 i = 0u; i < EMBED_SIZEOF(hidden) / EMBED_SIZEOF(hidden[0]); i++)
    {
        s_part.sts_hidden = hidden[i];
        TEST_ASSERT_FALSE(Tpm.startup(work));
        s_part.sts_hidden = 0u;
        protocore_tpm_dev_power_cycle(&s_part);
        TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    }
    TEST_ASSERT_TRUE(Tpm.startup(work));

    // A part of a message of 200 bytes is longer than one block. A part that does not set Expect after the first
    // block takes no more of the command.
    embed_u32 sequence = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_TRUE(Tpm.sign_begin(work, key, EMBED_NULL, 0u, &sequence));
    s_part.sts_hidden = PROTOCORE_TPM_DEV_STS_EXPECT;
    TEST_ASSERT_FALSE(Tpm.sign_feed(work, sequence, s_message, 200u));
    s_part.sts_hidden = 0u;

    // A burstCount of 0 is a part that never takes a byte.
    s_part.burst = 0u;
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    s_part.burst = 64u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
}

// A part that gives bytes past the size in the header keeps dataAvail set. The driver must not end the command
// while the TPM still has data.
void test_bytes_past_the_size_fail_the_call(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    s_part.extra_bytes = 1u;
    TEST_ASSERT_FALSE(Tpm.startup(work));
    s_part.extra_bytes = 0u;
    TEST_ASSERT_TRUE(Tpm.startup(work));
}

// One response byte that the part gives changed. Each change must fail the call. The table names the command, the
// byte, the change, and what the change makes wrong.
typedef struct
{
    embed_u8 command; /**< 0 startup, 1 sign_begin, 2 mldsa_public, 3 mldsa_sign_end */
    embed_u32 at;
    embed_u8 change;
    const char *wrong;
} TestTpmCorruption;

static const TestTpmCorruption s_corruptions[] = {
    {0u, 1u, 0x01u, "the tag"},
    {0u, 5u, 0x0Au, "a size of 0, shorter than the header"},
    {0u, 5u, 0x01u, "a size of 11, one byte more than the part gives"},
    {1u, 5u, 0x04u, "a size of 10, with no room for the handle of the sequence"},
    {2u, 11u, 0x01u, "the size of the TPM2B_PUBLIC"},
    {2u, 13u, 0x01u, "the type of the key"},
    {2u, 23u, 0x01u, "the parameter set"},
    {2u, 26u, 0x01u, "the length of the key"},
    {3u, 15u, 0x01u, "the algorithm of the signature"},
    {3u, 17u, 0x01u, "the length of the signature"},
};

void test_a_changed_response_byte_fails_the_call(void)
{
    embed_u8 *const work = protocore_tpm_span();
    for (embed_u32 i = 0u; i < EMBED_SIZEOF(s_corruptions) / EMBED_SIZEOF(s_corruptions[0]); i++)
    {
        const TestTpmCorruption *const corruption = &s_corruptions[i];
        TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
        TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
        embed_u32 key = 0u;
        embed_u32 sequence = 0u;
        embed_word len = 0u;
        if (corruption->command != 0u)
        {
            TEST_ASSERT_TRUE(Tpm.startup(work));
            TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
        }
        if (corruption->command == 3u)
        {
            TEST_ASSERT_TRUE(Tpm.sign_begin(work, key, EMBED_NULL, 0u, &sequence));
        }
        s_part.corrupt_at = corruption->at;
        s_part.corrupt_xor = corruption->change;
        embed_bool ok = EMBED_TRUE;
        if (corruption->command == 0u)
        {
            ok = Tpm.startup(work);
        }
        else if (corruption->command == 1u)
        {
            ok = Tpm.sign_begin(work, key, EMBED_NULL, 0u, &sequence);
        }
        else if (corruption->command == 2u)
        {
            ok = Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_44, s_pk, EMBED_SIZEOF(s_pk), &len);
        }
        else
        {
            ok = Tpm.mldsa_sign_end(work, sequence, key, PROTOCORE_TPM_MLDSA_44, s_sig, EMBED_SIZEOF(s_sig), &len);
        }
        TEST_ASSERT_FALSE_MESSAGE(ok, corruption->wrong);
    }
}

// A burstCount above one block, and the wait states at the bound of the driver and one past it.
void test_a_large_burst_and_the_bound_of_the_wait_states(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    s_part.burst = 300u;
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    sign_and_check(PROTOCORE_TPM_MLDSA_44);

    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    s_part.wait_states = (embed_u16)PROTOCORE_TPM_WAIT_STATES;
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    s_part.wait_states = (embed_u16)(PROTOCORE_TPM_WAIT_STATES + 1u);
    TEST_ASSERT_FALSE(Tpm.begin(work, &s_spi));
}

// A TPM_DID_VID of all zeros or all ones is a bus with no part that answers.
void test_a_vendor_of_all_zeros_or_all_ones(void)
{
    const embed_u32 vendors[] = {0u, 0xFFFFFFFFu};
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
        s_part.did_vid = vendors[i];
        TEST_ASSERT_FALSE(Tpm.begin(protocore_tpm_span(), &s_spi));
    }
}

// A part at an I2C address that the link names, and controllers that do not come up.
void test_an_i2c_address_and_a_controller_that_does_not_come_up(void)
{
    embed_u8 *const work = protocore_tpm_span();
    const TpmLink other = {.bus = PROTOCORE_TPM_BUS_I2C, .i2c_addr = 0x2Fu};
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_i2c(&s_part, 0x2Fu));
    TEST_ASSERT_TRUE(Tpm.begin(work, &other));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    protocore_bus_host_fail_begin();
    TEST_ASSERT_FALSE(Tpm.begin(work, &other));

    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    protocore_bus_host_fail_begin();
    TEST_ASSERT_FALSE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
}

// A refusal of TPM2_SequenceUpdate fails the feed, and a feed of no bytes sends no command.
void test_a_refused_part_of_a_message(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    TEST_ASSERT_TRUE(Tpm.startup(work));
    embed_u32 key = 0u;
    embed_u32 sequence = 0u;
    embed_word len = 0u;
    TEST_ASSERT_TRUE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_TRUE(Tpm.sign_begin(work, key, EMBED_NULL, 0u, &sequence));
    const embed_u32 commands = s_part.commands;
    TEST_ASSERT_TRUE(Tpm.sign_feed(work, sequence, EMBED_NULL, 0u));
    TEST_ASSERT_EQUAL_UINT32(commands, s_part.commands);
    s_part.refuse_code = PROTOCORE_TPM_DEV_CC_SEQUENCE_UPDATE;
    s_part.refuse_rc = PROTOCORE_TPM_DEV_RC_SIZE;
    TEST_ASSERT_FALSE(Tpm.sign_feed(work, sequence, s_message, 10u));
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_TPM_DEV_RC_SIZE, Tpm.response_code(work));
    s_part.refuse_code = 0u;
    // A signature that does not fit the buffer of the caller is a refusal.
    TEST_ASSERT_FALSE(Tpm.mldsa_sign_end(work, sequence, key, PROTOCORE_TPM_MLDSA_44, s_sig, 100u, &len));
    assert_clean_bus();
}

// Each entry refuses a EMBED_NULL or an out-of-range argument before any transfer.
void test_each_entry_refuses_a_missing_argument(void)
{
    embed_u8 *const work = protocore_tpm_span();
    TEST_ASSERT_TRUE(protocore_tpm_dev_place_spi(&s_part, TEST_TPM_SPI_HOST, TEST_TPM_CS_PIN));
    TEST_ASSERT_TRUE(Tpm.begin(work, &s_spi));
    const embed_u32 before = protocore_bus_host_count();
    embed_u32 key = 0u;
    embed_u32 sequence = 0u;
    embed_word len = 0u;
    TEST_ASSERT_FALSE(Tpm.begin(EMBED_NULL, &s_spi));
    TEST_ASSERT_FALSE(Tpm.begin(work, EMBED_NULL));
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, EMBED_NULL, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, EMBED_NULL, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_FALSE(Tpm.mldsa_primary(work, PROTOCORE_TPM_MLDSA_44, &key, s_pk, EMBED_SIZEOF(s_pk), EMBED_NULL));
    TEST_ASSERT_FALSE(Tpm.mldsa_public(work, key, 3u, s_pk, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_FALSE(Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_44, EMBED_NULL, EMBED_SIZEOF(s_pk), &len));
    TEST_ASSERT_FALSE(Tpm.mldsa_public(work, key, PROTOCORE_TPM_MLDSA_44, s_pk, EMBED_SIZEOF(s_pk), EMBED_NULL));
    TEST_ASSERT_FALSE(Tpm.sign_begin(work, key, EMBED_NULL, 0u, EMBED_NULL));
    TEST_ASSERT_FALSE(Tpm.sign_begin(work, key, EMBED_NULL, 3u, &sequence));
    TEST_ASSERT_FALSE(Tpm.mldsa_sign_end(work, sequence, key, 3u, s_sig, EMBED_SIZEOF(s_sig), &len));
    TEST_ASSERT_FALSE(
        Tpm.mldsa_sign_end(work, sequence, key, PROTOCORE_TPM_MLDSA_44, EMBED_NULL, EMBED_SIZEOF(s_sig), &len));
    TEST_ASSERT_FALSE(
        Tpm.mldsa_sign_end(work, sequence, key, PROTOCORE_TPM_MLDSA_44, s_sig, EMBED_SIZEOF(s_sig), EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT32(before, protocore_bus_host_count());
}
