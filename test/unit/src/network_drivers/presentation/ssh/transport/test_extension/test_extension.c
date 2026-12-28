// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// transport/extension.c (RFC 8308): the SSH_MSG_EXT_INFO message and the
// "server-sig-algs" name-list, in both host-key preference orders.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/extension/extension.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "shared/octets/octets.h"

#include <unity.h>

static embed_u8 extension_work[16]; // the borrow an entry takes; Extension never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_u32 rd32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

// A length-prefixed string at @p off: hands back its body and advances past it (RFC 4251 sec 5).
static const embed_u8 *take_str(const embed_u8 *p, embed_word *off, embed_u32 *out_len)
{
    *out_len = rd32(p + *off);
    const embed_u8 *body = p + *off + 4u;
    *off += 4u + *out_len;
    return body;
}

static embed_bool body_equals(const embed_u8 *body, embed_u32 len, const char *s)
{
    embed_u32 k = 0;
    for (; k < len; k++)
    {
        if (s[k] == 0 || body[k] != (embed_u8)s[k])
        {
            return EMBED_FALSE;
        }
    }
    return s[k] == 0;
}

// ---------------------------------------------------------------------------
// sec 2.3 SSH_MSG_EXT_INFO message
// ---------------------------------------------------------------------------
// "byte SSH_MSG_EXT_INFO (value 7) / uint32 nr-extensions / repeat ... string extension-name,
// string extension-value (binary)"

void test_sec2_3_message_starts_with_ext_info_and_a_count(void)
{
    embed_u8 out[512];
    embed_word len = 0;

    int extension_n = Extension.build(extension_work, out, &len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_EXT_INFO, out[0]);
    TEST_ASSERT_EQUAL_UINT8(7u, out[0]); // the section fixes the value at 7
    TEST_ASSERT_EQUAL_UINT32(1u, rd32(out + 1));
}

// The name/value pairs sit immediately after the count, and the message ends exactly where the last
// one does: nothing trailing, nothing short.
void test_sec2_3_one_name_value_pair_spans_the_whole_message(void)
{
    embed_u8 out[512];
    embed_word len = 0;
    int extension_n = Extension.build(extension_work, out, &len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);

    embed_word off = 5u; // past the type byte and nr-extensions
    embed_u32 nlen = 0;
    const embed_u8 *name = take_str(out, &off, &nlen);
    embed_u32 vlen = 0;
    (void)take_str(out, &off, &vlen);

    TEST_ASSERT_TRUE(body_equals(name, nlen, "server-sig-algs"));
    TEST_ASSERT_EQUAL_UINT32((embed_u32)len, (embed_u32)off);
}

// ---------------------------------------------------------------------------
// sec 3.1 "server-sig-algs"
// ---------------------------------------------------------------------------
// "string 'server-sig-algs' / name-list public-key-algorithms-accepted"

void test_sec3_1_extension_name_is_server_sig_algs(void)
{
    embed_u8 out[512];
    embed_word len = 0;
    int extension_n = Extension.build(extension_work, out, &len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);

    embed_word off = 5u;
    embed_u32 nlen = 0;
    const embed_u8 *name = take_str(out, &off, &nlen);

    TEST_ASSERT_EQUAL_UINT32(15u, nlen);
    TEST_ASSERT_TRUE(body_equals(name, nlen, "server-sig-algs"));
}

// A name-list is comma-separated with no empty entries (RFC 4251 sec 5). Thus no leading, trailing or
// doubled comma may appear in the value.
void test_sec3_1_value_is_a_well_formed_name_list(void)
{
    embed_u8 out[512];
    embed_word len = 0;
    int extension_n = Extension.build(extension_work, out, &len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);

    embed_word off = 5u;
    embed_u32 nlen = 0;
    (void)take_str(out, &off, &nlen);
    embed_u32 vlen = 0;
    const embed_u8 *val = take_str(out, &off, &vlen);

    TEST_ASSERT_TRUE(vlen > 0u);
    TEST_ASSERT_NOT_EQUAL(',', val[0]);
    TEST_ASSERT_NOT_EQUAL(',', val[vlen - 1u]);
    for (embed_u32 k = 1; k < vlen; k++)
    {
        if (val[k] == ',')
        {
            TEST_ASSERT_NOT_EQUAL(',', val[k - 1u]);
        }
    }
}

// The list names the algorithms a "publickey" request may be signed with. Thus every one this end can
// verify is present regardless of which host key it happens to hold.
void test_sec3_1_value_names_every_verifiable_algorithm(void)
{
    embed_u8 out[512];
    embed_word len = 0;
    int extension_n = Extension.build(extension_work, out, &len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);

    // The value body, NUL-terminated into a scratch buffer. Thus a substring search is well defined.
    embed_word off = 5u;
    embed_u32 nlen = 0;
    (void)take_str(out, &off, &nlen);
    embed_u32 vlen = 0;
    const embed_u8 *val = take_str(out, &off, &vlen);
    char buf[256];
    TEST_ASSERT_TRUE(vlen < EMBED_SIZEOF(buf));
    for (embed_u32 k = 0; k < vlen; k++)
    {
        buf[k] = (char)val[k];
    }
    buf[vlen] = 0;

    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("ssh-ed25519"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("ecdsa-sha2-nistp256"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("rsa-sha2-256"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("rsa-sha2-512"), .other_cap = MMGR_CARCER_MAX)));
}

// The one branch in the file: preference reorders the list without changing its membership. RFC
// 8332 puts rsa-sha2-512 ahead of rsa-sha2-256 either way.
void test_sec3_1_preference_reorders_but_keeps_the_same_members(void)
{
    embed_u8 a[512];
    embed_u8 b[512];
    embed_word alen = 0;
    embed_word blen = 0;

    ssh_kex_set_prefer_rsa(EMBED_FALSE);
    int extension_n = Extension.build(extension_work, a, &alen, EMBED_SIZEOF(a));
    TEST_ASSERT_EQUAL_INT(0, extension_n);
    ssh_kex_set_prefer_rsa(EMBED_TRUE);
    extension_n = Extension.build(extension_work, b, &blen, EMBED_SIZEOF(b));
    TEST_ASSERT_EQUAL_INT(0, extension_n);
    ssh_kex_set_prefer_rsa(EMBED_FALSE); // leave the module as it was found

    TEST_ASSERT_EQUAL_UINT32((embed_u32)alen, (embed_u32)blen);                 // same names, same total length
    TEST_ASSERT_NOT_EQUAL(0, ((int)(protocore_octets_eq(a, b, alen) ? 0 : 1))); // different order
}

void test_sec3_1_rsa_preference_puts_rsa_first(void)
{
    embed_u8 out[512];
    embed_word len = 0;

    ssh_kex_set_prefer_rsa(EMBED_TRUE);
    int extension_n = Extension.build(extension_work, out, &len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);
    ssh_kex_set_prefer_rsa(EMBED_FALSE);

    embed_word off = 5u;
    embed_u32 nlen = 0;
    (void)take_str(out, &off, &nlen);
    embed_u32 vlen = 0;
    const embed_u8 *val = take_str(out, &off, &vlen);

    TEST_ASSERT_TRUE(body_equals(val, 12u, "rsa-sha2-512"));
}

void test_sec3_1_default_preference_puts_ed25519_first(void)
{
    embed_u8 out[512];
    embed_word len = 0;

    ssh_kex_set_prefer_rsa(EMBED_FALSE);
    int extension_n = Extension.build(extension_work, out, &len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);

    embed_word off = 5u;
    embed_u32 nlen = 0;
    (void)take_str(out, &off, &nlen);
    embed_u32 vlen = 0;
    const embed_u8 *val = take_str(out, &off, &vlen);

    TEST_ASSERT_TRUE(body_equals(val, 11u, "ssh-ed25519"));
}

// ---------------------------------------------------------------------------
// The failure path
// ---------------------------------------------------------------------------

// A buffer too small for the whole message fails and not emitting a truncated one, which the
// peer would read as a malformed extension list.
void test_undersized_buffer_is_refused(void)
{
    embed_u8 out[512];
    embed_word full = 0;
    int extension_n = Extension.build(extension_work, out, &full, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(0, extension_n);

    for (embed_word cap = 0; cap < full; cap += 8u)
    {
        embed_word len = 0xFFFFu;
        int extension_n = Extension.build(extension_work, out, &len, cap);
        TEST_ASSERT_EQUAL_INT(-1, extension_n);
    }
    // One byte short still fails; exactly enough succeeds.
    embed_word len = 0;
    extension_n = Extension.build(extension_work, out, &len, full - 1u);
    TEST_ASSERT_EQUAL_INT(-1, extension_n);
    extension_n = Extension.build(extension_work, out, &len, full);
    TEST_ASSERT_EQUAL_INT(0, extension_n);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)full, (embed_u32)len);
}
