// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the tamper-evident hash-chained audit log (server/security/audit_log/audit_log.h).
//
// No standard governs this record layout. Thus the expectations below are properties that the construction must hold,
// for each implementation. A chain over SHA-256 (FIPS 180-4) shows a change only if the hash really covers EVERY
// covered field.
//
// The main case is test_chain_hash_is_sha256_over_the_documented_fields. It builds the hash of the first record again
// from `prev || seq_le || ts_le || category || msg_len || msg`, with the SHA-256 primitive directly. Thus the
// serialization must be the documented one, and not the bytes that this module gives to the hash. The tamper cases then
// walk one field at a time. A field that the hash omits passes verify() after a change, and each of those cases fails.
// The JSON string escape rules are RFC 8259 sec 7.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/clock/clock.h" // Clock.millis(): refresh the stamp a record carries
#include "server/core/worker/worker.h"
#include "server/security/audit_log/audit_log.h"
#include "shared/octets/octets.h"
#include "src/sha256.h"

#include <unity.h>

// SHA-256 borrows its working set from the caller; the test owns one, aligned for embed_u32.
EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 g_work[IDEMIP_SHA256_STREAM_BYTES];

void setUp(void)
{
    set_millis(0);
    Clock.millis(Clock.internal); // refresh the stamp audit_log records with
    AuditLog.reset(protocore_audit_log_span());
    AuditLogV.set_sink_args.sink = EMBED_NULL;
    AuditLog.set_sink(protocore_audit_log_span());
}
void tearDown(void)
{
}

// The ring is the test's own storage. Thus a tamper case writes through the const view.
static protocore_audit_entry *mutable_at(embed_u16 i)
{
    AuditLogV.at_args.i = i;
    AuditLog.at(protocore_audit_log_span());
    return (protocore_audit_entry *)AuditLogV.ptr;
}

static void put_le32(embed_u8 out[4], embed_u32 v)
{
    out[0] = (embed_u8)(v & 0xFFu);
    out[1] = (embed_u8)((v >> 8) & 0xFFu);
    out[2] = (embed_u8)((v >> 16) & 0xFFu);
    out[3] = (embed_u8)((v >> 24) & 0xFFu);
}

// SHA-256(prev || seq_le || ts_le || category || msg_len || msg), the chain hash's definition.
static void chain_hash(const embed_u8 prev[PROTOCORE_AUDIT_HASH_LEN], const protocore_audit_entry *e,
                       embed_u8 out[PROTOCORE_AUDIT_HASH_LEN])
{
    embed_u8 *const c = g_work;
    embed_u8 le[4];
    sha256.begin(c);
    sha256.take(c, prev, PROTOCORE_AUDIT_HASH_LEN);
    put_le32(le, e->seq);
    sha256.take(c, le, 4);
    put_le32(le, e->ts);
    sha256.take(c, le, 4);
    const embed_u8 cat = (embed_u8)e->category;
    sha256.take(c, &cat, 1);
    const embed_u8 mlen = (embed_u8)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (e->msg), .cap = MMGR_CARCER_MAX);
    sha256.take(c, &mlen, 1);
    sha256.take(c, (const embed_u8 *)e->msg, mlen);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = sha256.finish(c), .bytes = PROTOCORE_AUDIT_HASH_LEN);
}

// The chain starts from a genesis anchor of 32 zero octets. The stored hash of the first record is the SHA-256 of that
// anchor, then the own fields of the record in the documented order.
void test_chain_hash_is_sha256_over_the_documented_fields(void)
{
    static const embed_u8 GENESIS[PROTOCORE_AUDIT_HASH_LEN] = {0};

    set_millis(0x11223344u);
    Clock.millis(Clock.internal); // refresh the stamp audit_log records with
    AuditLogV.append_args.category = PROTOCORE_AUDIT_AUTH;
    AuditLogV.append_args.msg = "login alice";
    AuditLog.append(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32(1u, AuditLogV.ms);

    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    const protocore_audit_entry *e = AuditLogV.ptr;
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(1u, e->seq);
    TEST_ASSERT_EQUAL_UINT32(0x11223344u, e->ts);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_AUDIT_AUTH, e->category);

    embed_u8 want[PROTOCORE_AUDIT_HASH_LEN];
    chain_hash(GENESIS, e, want);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, e->hash, PROTOCORE_AUDIT_HASH_LEN);

    // The second record chains the hash of the first record, and not the genesis anchor.
    set_millis(0x55667788u);
    Clock.millis(Clock.internal); // refresh the stamp audit_log records with
    AuditLogV.append_args.category = PROTOCORE_AUDIT_CONFIG;
    AuditLogV.append_args.msg = "set http_port=80";
    AuditLog.append(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32(2u, AuditLogV.ms);
    AuditLogV.at_args.i = 1;
    AuditLog.at(protocore_audit_log_span());
    const protocore_audit_entry *f = AuditLogV.ptr;
    chain_hash(e->hash, f, want);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, f->hash, PROTOCORE_AUDIT_HASH_LEN);
}

// Sequence numbers start at 1 and are monotonic. Each record keeps the message of its append.
void test_seq_is_monotonic_from_one(void)
{
    AuditLogV.append_args.category = PROTOCORE_AUDIT_AUTH;
    AuditLogV.append_args.msg = "login alice";
    AuditLog.append(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32(1u, AuditLogV.ms);
    AuditLogV.append_args.category = PROTOCORE_AUDIT_AUTH_FAIL;
    AuditLogV.append_args.msg = "bad password bob";
    AuditLog.append(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32(2u, AuditLogV.ms);
    AuditLogV.append_args.category = PROTOCORE_AUDIT_CONFIG;
    AuditLogV.append_args.msg = "set http_port=80";
    AuditLog.append(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32(3u, AuditLogV.ms);
    AuditLog.count(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT16(3u, AuditLogV.value);
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("login alice", AuditLogV.ptr->msg);
    AuditLogV.at_args.i = 2;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("set http_port=80", AuditLogV.ptr->msg);
    AuditLogV.at_args.i = 3;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_NULL(AuditLogV.ptr);
    AuditLogV.at_args.i = 0xFFFFu;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_NULL(AuditLogV.ptr);
}

// An unchanged chain verifies, and the call does not touch the out-parameter when it does.
void test_untouched_chain_verifies(void)
{
    for (int i = 0; i < 10; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_ACCESS;
        AuditLogV.append_args.msg = "GET /resource";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }
    embed_u32 broken = 999u;
    AuditLogV.verify_args.first_broken_seq = &broken;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok);
    TEST_ASSERT_EQUAL_UINT32(999u, broken);
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok); // the out-parameter is optional
}

// An empty log is a complete chain of nothing. Thus it verifies.
void test_empty_log_verifies(void)
{
    AuditLog.count(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT16(0u, AuditLogV.value);
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok);
}

// Every field that the hash covers, changed one at a time. Each must break the chain. The verify must report each at
// the seq of the changed record.
void test_every_covered_field_is_tamper_evident(void)
{
    for (int i = 0; i < 6; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
        AuditLogV.append_args.msg = "tick";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }

    // the message
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (mutable_at(3)->msg), .src = ("EVIL"), .cap = MMGR_CARCER_MAX);
    embed_u32 broken = 0;
    AuditLogV.verify_args.first_broken_seq = &broken;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_FALSE(AuditLogV.ok);
    TEST_ASSERT_EQUAL_UINT32(4u, broken);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (mutable_at(3)->msg), .src = ("tick"), .cap = MMGR_CARCER_MAX);
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok); // A restore of it restores the chain.

    // the category
    mutable_at(1)->category = PROTOCORE_AUDIT_ADMIN;
    broken = 0;
    AuditLogV.verify_args.first_broken_seq = &broken;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_FALSE(AuditLogV.ok);
    TEST_ASSERT_EQUAL_UINT32(2u, broken);
    mutable_at(1)->category = PROTOCORE_AUDIT_SYSTEM;

    // the timestamp
    mutable_at(2)->ts ^= 0x1000u;
    broken = 0;
    AuditLogV.verify_args.first_broken_seq = &broken;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_FALSE(AuditLogV.ok);
    TEST_ASSERT_EQUAL_UINT32(3u, broken);
    mutable_at(2)->ts ^= 0x1000u;

    // the sequence number
    mutable_at(4)->seq += 1000u;
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_FALSE(AuditLogV.ok);
    mutable_at(4)->seq -= 1000u;

    // the stored hash itself
    mutable_at(0)->hash[0] ^= 0xFFu;
    broken = 0;
    AuditLogV.verify_args.first_broken_seq = &broken;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_FALSE(AuditLogV.ok);
    TEST_ASSERT_EQUAL_UINT32(1u, broken);
    mutable_at(0)->hash[0] ^= 0xFFu;

    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok);
}

// A change of the order of two records breaks the chain, though each record is genuine by itself. The hash of each
// covers the hash of its predecessor. Thus the order is part of the signed data.
void test_reordering_breaks_the_chain(void)
{
    for (int i = 0; i < 5; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_ACCESS;
        AuditLogV.append_args.msg = "a";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
        AuditLogV.append_args.category = PROTOCORE_AUDIT_ADMIN;
        AuditLogV.append_args.msg = "b";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }
    AuditLogV.at_args.i = 2;
    AuditLog.at(protocore_audit_log_span());
    protocore_audit_entry tmp = *AuditLogV.ptr;
    AuditLogV.at_args.i = 5;
    AuditLog.at(protocore_audit_log_span());
    *mutable_at(2) = *AuditLogV.ptr;
    *mutable_at(5) = tmp;
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_FALSE(AuditLogV.ok);
}

// A record whose message repeats an earlier one still has a different hash, because the hash covers the seq. If not,
// two identical events can change places.
void test_identical_messages_hash_differently(void)
{
    AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
    AuditLogV.append_args.msg = "same";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;
    AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
    AuditLogV.append_args.msg = "same";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;
    // One result member. Thus the case copies the first record out before the second call overwrites it.
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    protocore_audit_entry first = *AuditLogV.ptr;
    AuditLogV.at_args.i = 1;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_NOT_EQUAL(
        0, ((int)(protocore_octets_eq(first.hash, AuditLogV.ptr->hash, PROTOCORE_AUDIT_HASH_LEN) ? 0 : 1)));
}

// The ring has a fixed size. Past its depth, the oldest record goes, and the kept window has a cap. The sequence
// numbers that stay are the newest ones. The moving anchor keeps that window a complete chain. Thus it still verifies
// end to end.
void test_the_retained_window_verifies_after_the_ring_wraps(void)
{
    const int extra = 8;
    for (int i = 0; i < PROTOCORE_AUDIT_LOG_ENTRIES + extra; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
        AuditLogV.append_args.msg = "msg";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }
    AuditLog.count(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT16((embed_u16)PROTOCORE_AUDIT_LOG_ENTRIES, AuditLogV.value);
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(extra + 1), AuditLogV.ptr->seq);
    AuditLog.count(protocore_audit_log_span());
    AuditLogV.at_args.i = (embed_u16)(AuditLogV.value - 1);
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(PROTOCORE_AUDIT_LOG_ENTRIES + extra), AuditLogV.ptr->seq);
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok);
}

// The anchor makes eviction safe. After a wrap, the verify still checks the OLDEST kept record against it. Thus the
// verify still catches a change to the record that an attacker expects to have no anchor.
void test_the_oldest_retained_record_is_still_anchored(void)
{
    for (int i = 0; i < PROTOCORE_AUDIT_LOG_ENTRIES + 5; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
        AuditLogV.append_args.msg = "x";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }
    protocore_audit_entry *oldest = mutable_at(0);
    const embed_u32 seq = oldest->seq;
    oldest->msg[0] = 'y';
    embed_u32 broken = 0;
    AuditLogV.verify_args.first_broken_seq = &broken;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_FALSE(AuditLogV.ok);
    TEST_ASSERT_EQUAL_UINT32(seq, broken);
}

// A message longer than the record truncates, does not overrun, and stays null-terminated.
void test_a_long_message_is_truncated(void)
{
    char big[PROTOCORE_AUDIT_MSG_LEN * 2];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('A'), .bytes = (EMBED_SIZEOF(big) - 1));
    big[EMBED_SIZEOF(big) - 1] = '\0';

    AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
    AuditLogV.append_args.msg = big;
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    const protocore_audit_entry *e = AuditLogV.ptr;
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_AUDIT_MSG_LEN - 1u,
                           (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (e->msg), .cap = MMGR_CARCER_MAX));
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok);

    AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
    AuditLogV.append_args.msg = EMBED_NULL;
    AuditLog.append(protocore_audit_log_span());
    // a null message is an empty one, not a dereference
    (void)AuditLogV.ms;
    AuditLogV.at_args.i = 1;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("", AuditLogV.ptr->msg);
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok);
}

// Reset empties the ring, starts the sequence again at 1, and returns the anchor to genesis. Thus the record after it
// has exactly the hash of the first record.
void test_reset_returns_the_chain_to_genesis(void)
{
    set_millis(7u);
    Clock.millis(Clock.internal); // refresh the stamp audit_log records with
    AuditLogV.append_args.category = PROTOCORE_AUDIT_AUTH;
    AuditLogV.append_args.msg = "first";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;
    embed_u8 before[PROTOCORE_AUDIT_HASH_LEN];
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (before), .src = (AuditLogV.ptr->hash),
               .bytes = (PROTOCORE_AUDIT_HASH_LEN));

    for (int i = 0; i < 4; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
        AuditLogV.append_args.msg = "noise";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }
    AuditLog.reset(protocore_audit_log_span());
    AuditLog.count(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT16(0u, AuditLogV.value);

    set_millis(7u);
    Clock.millis(Clock.internal); // refresh the stamp audit_log records with
    AuditLogV.append_args.category = PROTOCORE_AUDIT_AUTH;
    AuditLogV.append_args.msg = "first";
    AuditLog.append(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_UINT32(1u, AuditLogV.ms);
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(before, AuditLogV.ptr->hash, PROTOCORE_AUDIT_HASH_LEN);
}

// The sink sees each record once, at append time, with the hash already set. Thus a durable store can hold the same
// chain as the RAM window.
static embed_u16 g_sink_calls;
static protocore_audit_entry g_sink_last;

static void capture(const protocore_audit_entry *e)
{
    g_sink_calls++;
    g_sink_last = *e;
}

void test_the_sink_receives_the_complete_record(void)
{
    g_sink_calls = 0;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&g_sink_last), .val = (embed_u8)(0),
               .bytes = (EMBED_SIZEOF(g_sink_last)));
    AuditLogV.set_sink_args.sink = capture;
    AuditLog.set_sink(protocore_audit_log_span());

    AuditLogV.append_args.category = PROTOCORE_AUDIT_ADMIN;
    AuditLogV.append_args.msg = "reboot";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;
    TEST_ASSERT_EQUAL_UINT16(1u, g_sink_calls);
    TEST_ASSERT_EQUAL_UINT32(1u, g_sink_last.seq);
    TEST_ASSERT_EQUAL_STRING("reboot", g_sink_last.msg);
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(AuditLogV.ptr->hash, g_sink_last.hash, PROTOCORE_AUDIT_HASH_LEN);

    AuditLogV.set_sink_args.sink = EMBED_NULL;
    AuditLog.set_sink(protocore_audit_log_span());
    AuditLogV.append_args.category = PROTOCORE_AUDIT_ADMIN;
    AuditLogV.append_args.msg = "again";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;
    TEST_ASSERT_EQUAL_UINT16(1u, g_sink_calls); // detached
}

// The wire names of the standard categories, and the documented fallback for anything else.
void test_category_names(void)
{
    AuditLogV.cat_name_args.category = PROTOCORE_AUDIT_SYSTEM;
    AuditLog.cat_name(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("system", AuditLogV.text);
    AuditLogV.cat_name_args.category = PROTOCORE_AUDIT_AUTH;
    AuditLog.cat_name(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("auth", AuditLogV.text);
    AuditLogV.cat_name_args.category = PROTOCORE_AUDIT_AUTH_FAIL;
    AuditLog.cat_name(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("auth_fail", AuditLogV.text);
    AuditLogV.cat_name_args.category = PROTOCORE_AUDIT_ACCESS;
    AuditLog.cat_name(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("access", AuditLogV.text);
    AuditLogV.cat_name_args.category = PROTOCORE_AUDIT_CONFIG;
    AuditLog.cat_name(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("config", AuditLogV.text);
    AuditLogV.cat_name_args.category = PROTOCORE_AUDIT_ADMIN;
    AuditLog.cat_name(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("admin", AuditLogV.text);
    AuditLogV.cat_name_args.category = (protocore_audit_cat)200;
    AuditLog.cat_name(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_STRING("system", AuditLogV.text);
}

// One record renders as a JSON object with seq, ts, the category name, the message, and the hash as 64 lowercase hex
// characters.
void test_format_renders_one_record(void)
{
    set_millis(4242u);
    Clock.millis(Clock.internal); // refresh the stamp audit_log records with
    AuditLogV.append_args.category = PROTOCORE_AUDIT_AUTH_FAIL;
    AuditLogV.append_args.msg = "bad password";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;

    static const char HEAD[] = "{\"seq\":1,\"ts\":4242,\"cat\":\"auth_fail\",\"msg\":\"bad password\",\"hash\":\"";

    char out[512];
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    AuditLogV.format_args.entry = AuditLogV.ptr;
    AuditLogV.format_args.out = out;
    AuditLogV.format_args.cap = EMBED_SIZEOF(out);
    AuditLog.format(protocore_audit_log_span());
    int n = AuditLogV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_INT(n, (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_STRING_LEN(HEAD, out, EMBED_SIZEOF(HEAD) - 1);
    TEST_ASSERT_EQUAL_CHAR('}', out[n - 1]);
    TEST_ASSERT_EQUAL_CHAR('"', out[n - 2]);

    // the hash is 64 hex characters, lowercase
    const char *h =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"hash\":\""), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(h);
    h += 8;
    for (int i = 0; i < PROTOCORE_AUDIT_HASH_LEN * 2; i++)
    {
        char c = h[i];
        TEST_ASSERT_TRUE((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    }
    TEST_ASSERT_EQUAL_CHAR('"', h[PROTOCORE_AUDIT_HASH_LEN * 2]);
}

// RFC 8259 sec 7: a quotation mark, a reverse solidus and the control characters need an escape inside a JSON string.
// If not, the message closes the string, and the attacker controls the shape of the document.
void test_format_escapes_the_message(void)
{
    AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
    AuditLogV.append_args.msg = "a\"b\\c\nd\re\tf\x01g";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;

    char out[512];
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    AuditLogV.format_args.entry = AuditLogV.ptr;
    AuditLogV.format_args.out = out;
    AuditLogV.format_args.cap = EMBED_SIZEOF(out);
    AuditLog.format(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.n > 0);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\\\""), .other_cap = MMGR_CARCER_MAX))); // "
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\\\\"), .other_cap = MMGR_CARCER_MAX))); // backslash
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\\n"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\\r"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\\t"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX, .other = ("\\u0001"),
        .other_cap = MMGR_CARCER_MAX))); // sec 7: below U+0020 goes to \u00XX
    // exactly two unescaped quotes surround the message. Thus the string is still one string
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"msg\":\"a\\\"b"), .other_cap = MMGR_CARCER_MAX)));
}

// Every capacity short of what the record needs gives 0, and never a partial object. A truncated JSON line in a durable
// store is a record that nothing can parse.
void test_format_fails_closed_at_every_short_capacity(void)
{
    AuditLogV.append_args.category = PROTOCORE_AUDIT_ACCESS;
    AuditLogV.append_args.msg = "GET /x";
    AuditLog.append(protocore_audit_log_span());
    (void)AuditLogV.ms;
    char full[512];
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    AuditLogV.format_args.entry = AuditLogV.ptr;
    AuditLogV.format_args.out = full;
    AuditLogV.format_args.cap = EMBED_SIZEOF(full);
    AuditLog.format(protocore_audit_log_span());
    int need = AuditLogV.n;
    TEST_ASSERT_TRUE(need > 0);

    char small[512];
    for (int cap = 0; cap <= need; cap++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (small), .val = (embed_u8)('#'), .bytes = (EMBED_SIZEOF(small)));
        AuditLogV.at_args.i = 0;
        AuditLog.at(protocore_audit_log_span());
        AuditLogV.format_args.entry = AuditLogV.ptr;
        AuditLogV.format_args.out = small;
        AuditLogV.format_args.cap = (embed_word)cap;
        AuditLog.format(protocore_audit_log_span());
        TEST_ASSERT_EQUAL_INT(0, AuditLogV.n);
    }
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    AuditLogV.format_args.entry = AuditLogV.ptr;
    AuditLogV.format_args.out = small;
    AuditLogV.format_args.cap = (embed_word)need + 1u;
    AuditLog.format(protocore_audit_log_span());
    // one octet more than the text is exactly enough, for the NUL
    TEST_ASSERT_EQUAL_INT(need, AuditLogV.n);

    AuditLogV.format_args.entry = EMBED_NULL;
    AuditLogV.format_args.out = full;
    AuditLogV.format_args.cap = EMBED_SIZEOF(full);
    AuditLog.format(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_INT(0, AuditLogV.n);
    AuditLogV.at_args.i = 0;
    AuditLog.at(protocore_audit_log_span());
    AuditLogV.format_args.entry = AuditLogV.ptr;
    AuditLogV.format_args.out = EMBED_NULL;
    AuditLogV.format_args.cap = EMBED_SIZEOF(full);
    AuditLog.format(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_INT(0, AuditLogV.n);
}

// The dump reports the window and its integrity, and says which record broke when it is broken.
void test_dump_reports_integrity(void)
{
    for (int i = 0; i < 3; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_SYSTEM;
        AuditLogV.append_args.msg = "e";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }

    static const char HEAD[] = "{\"intact\":true,\"count\":3,\"entries\":[";

    char out[2048];
    AuditLogV.dump_json_args.out = out;
    AuditLogV.dump_json_args.cap = EMBED_SIZEOF(out);
    AuditLog.dump_json(protocore_audit_log_span());
    int n = AuditLogV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_INT(n, (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_STRING_LEN(HEAD, out, EMBED_SIZEOF(HEAD) - 1);
    TEST_ASSERT_EQUAL_CHAR('}', out[n - 1]);
    TEST_ASSERT_EQUAL_CHAR(']', out[n - 2]);
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("first_broken"), .other_cap = MMGR_CARCER_MAX)));

    mutable_at(1)->msg[0] = 'Z';
    AuditLogV.dump_json_args.out = out;
    AuditLogV.dump_json_args.cap = EMBED_SIZEOF(out);
    AuditLog.dump_json(protocore_audit_log_span());
    n = AuditLogV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"intact\":false"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\"first_broken\":2"), .other_cap = MMGR_CARCER_MAX)));
}

// The dump fails closed at every capacity short of what it needs. It does not write a document without its closing
// bracket.
void test_dump_fails_closed_at_every_short_capacity(void)
{
    for (int i = 0; i < 3; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_ADMIN;
        AuditLogV.append_args.msg = "e";
        AuditLog.append(protocore_audit_log_span());
        (void)AuditLogV.ms;
    }
    char full[2048];
    AuditLogV.dump_json_args.out = full;
    AuditLogV.dump_json_args.cap = EMBED_SIZEOF(full);
    AuditLog.dump_json(protocore_audit_log_span());
    int need = AuditLogV.n;
    TEST_ASSERT_TRUE(need > 0);

    char small[2048];
    for (int cap = 0; cap <= need; cap++)
    {
        AuditLogV.dump_json_args.out = small;
        AuditLogV.dump_json_args.cap = (embed_word)cap;
        AuditLog.dump_json(protocore_audit_log_span());
        TEST_ASSERT_EQUAL_INT(0, AuditLogV.n);
    }
    AuditLogV.dump_json_args.out = small;
    AuditLogV.dump_json_args.cap = (embed_word)need + 1u;
    AuditLog.dump_json(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_INT(need, AuditLogV.n);
    AuditLogV.dump_json_args.out = EMBED_NULL;
    AuditLogV.dump_json_args.cap = EMBED_SIZEOF(full);
    AuditLog.dump_json(protocore_audit_log_span());
    TEST_ASSERT_EQUAL_INT(0, AuditLogV.n);
}

// An empty log still dumps a well-formed document with an empty entry array.
void test_dump_of_an_empty_log(void)
{
    char out[256];
    AuditLogV.dump_json_args.out = out;
    AuditLogV.dump_json_args.cap = EMBED_SIZEOF(out);
    AuditLog.dump_json(protocore_audit_log_span());
    int n = AuditLogV.n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_STRING("{\"intact\":true,\"count\":0,\"entries\":[]}", out);
}

// The log needs no bytes of the pool. Thus an append with a full pool still makes a record that verifies.
void test_an_append_with_a_full_pool_keeps_the_chain(void)
{
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(taken);
    for (int i = 0; i < 3; i++)
    {
        AuditLogV.append_args.category = PROTOCORE_AUDIT_AUTH;
        AuditLogV.append_args.msg = "login refused";
        AuditLog.append(protocore_audit_log_span());
    }
    AuditLogV.verify_args.first_broken_seq = EMBED_NULL;
    AuditLog.verify(protocore_audit_log_span());
    guard->buf_release(taken, protocore_secure_owner());
    TEST_ASSERT_TRUE(AuditLogV.ok);
    AuditLog.verify(protocore_audit_log_span());
    TEST_ASSERT_TRUE(AuditLogV.ok);
}

// A document that does not fit is no document, for a log with no record too.
void test_dump_of_an_empty_log_fails_closed(void)
{
    char out[64];
    const int need = (int)EMBED_SIZEOF("{\"intact\":true,\"count\":0,\"entries\":[]}") - 1;
    for (int cap = 1; cap <= need + 1; cap++)
    {
        AuditLogV.dump_json_args.out = out;
        AuditLogV.dump_json_args.cap = (embed_word)cap; // Explicit cast: a positive count
        AuditLog.dump_json(protocore_audit_log_span());
        TEST_ASSERT_EQUAL_INT(cap > need ? need : 0, AuditLogV.n);
    }
}

// Each capacity cuts a record at another place, in an escape too. No cut record goes out.
void test_format_of_a_message_with_escapes_fails_closed(void)
{
    char out[512];
    AuditLogV.append_args.category = PROTOCORE_AUDIT_ADMIN;
    AuditLogV.append_args.msg = "a\"\\\n\r\t\x01z";
    AuditLog.append(protocore_audit_log_span());
    AuditLogV.format_args.entry = mutable_at(0u);
    AuditLogV.format_args.out = out;
    AuditLogV.format_args.cap = EMBED_SIZEOF(out);
    AuditLog.format(protocore_audit_log_span());
    const int need = AuditLogV.n;
    TEST_ASSERT_TRUE(need > 0);
    for (int cap = 1; cap <= need; cap++)
    {
        AuditLogV.format_args.cap = (embed_word)cap; // Explicit cast: a positive count
        AuditLog.format(protocore_audit_log_span());
        TEST_ASSERT_EQUAL_INT(0, AuditLogV.n);
    }
}
