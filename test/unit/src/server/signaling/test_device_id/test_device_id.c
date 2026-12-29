// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the MAC-derived device UUID (server/signaling/device_id.h).
//
// A name-based UUIDv5 is SHA-1(namespace_bytes || name) with the version nibble overwritten to 5
// and the top two bits of octet 8 set to 0b10 (RFC 9562 sec 5.5, formerly RFC 4122 sec 4.3). The
// load-bearing case is test_rfc9562_published_uuidv5_vector: RFC 9562 App. A.4 publishes one worked
// example of that construction - DNS namespace 6ba7b810-9dad-11d1-80b4-00c04fd430c8, name
// "www.example.com", SHA-1 2ed6657de927468b55e12665a8aea6a22dee3e35, final UUID
// 2ed6657d-e927-568b-95e1-2665a8aea6a2 - and reproducing it with the same SHA-1 the module uses is
// what proves the reference construction below is the RFC's and not a second guess at it.
//
// Every other expectation is then the module's own name rule measured against that reference: the
// name is the six MAC octets as twelve lowercase hex characters with no separators.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/core/worker/worker.h" // the secure pool that a case fills
#include "server/signaling/device_id/device_id.h"
#include "src/sha1.h"

#include <unity.h>

static embed_u8 device_id_work[16]; // the borrow an entry takes; DeviceId never reads it

EMBED_ALIGN(IDEMIP_ALIGN) static embed_u8 tw[4096]; // the borrow every namespace call in this suite runs out of

// The SHA-1 digest of a whole message
static void sha1_of(const embed_u8 *msg, embed_word len, embed_u8 *out)
{
    sha1.begin(tw);
    sha1.take(tw, msg, len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = sha1.finish(tw), .bytes = IDEMIP_SHA1_LEN);
}

// RFC 9562 Table 3: the DNS namespace ID, as its sixteen octets.
static const embed_u8 NS_DNS[16] = {0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
                                    0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8};

void setUp(void)
{
}
void tearDown(void)
{
}

static const char HEX[] = "0123456789abcdef";

// RFC 9562 sec 5.5: hash the namespace octets followed by the name, keep the first 16 octets of the
// digest, overwrite the version nibble with 5 and the variant bits with 0b10, then print 8-4-4-4-12.
static void uuid5(const embed_u8 ns[16], const char *name, embed_word name_len, char out[PROTOCORE_UUID_STR_LEN])
{
    embed_u8 in[16 + 64];
    TEST_ASSERT_TRUE(name_len <= EMBED_SIZEOF(in) - 16u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (in), .src = (ns), .bytes = (16));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (in + 16), .src = (name), .bytes = (name_len));

    embed_u8 h[IDEMIP_SHA1_LEN];
    sha1_of(in, 16 + name_len, h);
    h[6] = (embed_u8)((h[6] & 0x0Fu) | 0x50u);
    h[8] = (embed_u8)((h[8] & 0x3Fu) | 0x80u);

    static const int GROUP[5] = {4, 2, 2, 2, 6};
    int hi = 0;
    int oi = 0;
    for (int g = 0; g < 5; g++)
    {
        if (g)
        {
            out[oi++] = '-';
        }
        for (int b = 0; b < GROUP[g]; b++)
        {
            out[oi++] = HEX[(h[hi] >> 4) & 0x0Fu];
            out[oi++] = HEX[h[hi] & 0x0Fu];
            hi++;
        }
    }
    out[oi] = '\0';
}

// The module's UUID for @p mac.
static void uuid_of(const embed_u8 mac[6], char out[PROTOCORE_UUID_STR_LEN])
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)('#'), .bytes = (PROTOCORE_UUID_STR_LEN));
    DeviceIdV.args.mac = mac;
    DeviceIdV.args.out = out;
    DeviceId.from_mac(device_id_work);
}

// The twelve lowercase hex characters the module names a MAC by.
static void mac_name(const embed_u8 mac[6], char out[13])
{
    for (int i = 0; i < 6; i++)
    {
        out[2 * i] = HEX[(mac[i] >> 4) & 0x0Fu];
        out[2 * i + 1] = HEX[mac[i] & 0x0Fu];
    }
    out[12] = '\0';
}

// RFC 9562 App. A.4, reproduced through the same SHA-1 the module hashes with.
void test_rfc9562_published_uuidv5_vector(void)
{
    // the published SHA-1, before the version and variant octets are overwritten
    static const embed_u8 WANT_SHA1[IDEMIP_SHA1_LEN] = {0x2e, 0xd6, 0x65, 0x7d, 0xe9, 0x27, 0x46, 0x8b, 0x55, 0xe1,
                                                        0x26, 0x65, 0xa8, 0xae, 0xa6, 0xa2, 0x2d, 0xee, 0x3e, 0x35};
    embed_u8 in[16 + 15];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (in), .src = (NS_DNS), .bytes = (16));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (in + 16), .src = ("www.example.com"), .bytes = (15));
    embed_u8 got[IDEMIP_SHA1_LEN];
    sha1_of(in, EMBED_SIZEOF(in), got);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_SHA1, got, EMBED_SIZEOF(WANT_SHA1));

    char out[PROTOCORE_UUID_STR_LEN];
    uuid5(NS_DNS, "www.example.com", 15, out);
    TEST_ASSERT_EQUAL_STRING("2ed6657d-e927-568b-95e1-2665a8aea6a2", out);
}

// The module's UUID for a MAC is the UUIDv5 of that MAC's lowercase hex under the DNS namespace.
void test_the_uuid_is_uuidv5_of_the_mac_hex(void)
{
    static const embed_u8 MACS[4][6] = {
        {0x24, 0x0a, 0xc4, 0x11, 0x22, 0x33},
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
        {0xde, 0xad, 0xbe, 0xef, 0x01, 0x02},
    };
    for (embed_word i = 0; i < 4; i++)
    {
        char name[13];
        char want[PROTOCORE_UUID_STR_LEN];
        char got[PROTOCORE_UUID_STR_LEN];
        mac_name(MACS[i], name);
        uuid5(NS_DNS, name, 12, want);
        uuid_of(MACS[i], got);
        TEST_ASSERT_EQUAL_STRING_MESSAGE(want, got, name);
    }
}

// RFC 9562 sec 4: the version nibble is the first character of the third group, and the variant is
// the top bits of the first character of the fourth group - 8, 9, a or b.
void test_the_version_and_variant_nibbles(void)
{
    for (unsigned k = 0; k < 64u; k++)
    {
        embed_u8 mac[6] = {(embed_u8)k, (embed_u8)(k * 7u), (embed_u8)(k * 13u), 0x11, 0x22, 0x33};
        char out[PROTOCORE_UUID_STR_LEN];
        uuid_of(mac, out);
        TEST_ASSERT_EQUAL_CHAR_MESSAGE('5', out[14], out); // version 5
        char v = out[19];
        TEST_ASSERT_TRUE_MESSAGE(v == '8' || v == '9' || v == 'a' || v == 'b', out); // variant 0b10
    }
}

// The text form is 8-4-4-4-12 lowercase hex with dashes, 36 characters plus the terminator.
void test_the_text_form(void)
{
    static const embed_u8 MAC[6] = {0x24, 0x0a, 0xc4, 0x11, 0x22, 0x33};
    char out[PROTOCORE_UUID_STR_LEN];
    uuid_of(MAC, out);

    TEST_ASSERT_EQUAL_UINT(36u,
                           (unsigned)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_UINT(37u, (unsigned)PROTOCORE_UUID_STR_LEN);
    TEST_ASSERT_EQUAL_CHAR('\0', out[36]);

    static const int DASH[4] = {8, 13, 18, 23};
    for (int i = 0; i < 36; i++)
    {
        embed_bool is_dash = EMBED_FALSE;
        for (int d = 0; d < 4; d++)
        {
            is_dash = is_dash || (i == DASH[d]);
        }
        if (is_dash)
        {
            TEST_ASSERT_EQUAL_CHAR_MESSAGE('-', out[i], out);
        }
        else
        {
            TEST_ASSERT_TRUE_MESSAGE((out[i] >= '0' && out[i] <= '9') || (out[i] >= 'a' && out[i] <= 'f'), out);
        }
    }
}

// The same MAC always yields the same UUID, which is what makes it a stable identity that needs no
// storage. Formatting a different one in between does not change it.
void test_the_uuid_is_stable_for_a_mac(void)
{
    static const embed_u8 A[6] = {0x24, 0x0a, 0xc4, 0x11, 0x22, 0x33};
    static const embed_u8 B[6] = {0x24, 0x0a, 0xc4, 0x11, 0x22, 0x34};

    char first[PROTOCORE_UUID_STR_LEN];
    char other[PROTOCORE_UUID_STR_LEN];
    char again[PROTOCORE_UUID_STR_LEN];
    uuid_of(A, first);
    uuid_of(B, other);
    uuid_of(A, again);
    TEST_ASSERT_EQUAL_STRING(first, again);
    TEST_ASSERT_TRUE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (first), .other = (other), .cap = MMGR_CARCER_MAX,
                                  .ci = EMBED_FALSE)) != 0);
}

// Every octet of the MAC reaches the name. Thus no two addresses that differ anywhere share a UUID.
void test_every_mac_octet_changes_the_uuid(void)
{
    static const embed_u8 BASE[6] = {0x24, 0x0a, 0xc4, 0x11, 0x22, 0x33};
    char base[PROTOCORE_UUID_STR_LEN];
    uuid_of(BASE, base);

    for (int i = 0; i < 6; i++)
    {
        embed_u8 mac[6];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (mac), .src = (BASE), .bytes = (EMBED_SIZEOF(mac)));
        mac[i] ^= 0x01u;
        char out[PROTOCORE_UUID_STR_LEN];
        uuid_of(mac, out);
        TEST_ASSERT_TRUE_MESSAGE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (base), .other = (out),
                                              .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)) != 0,
                                 out);
    }

    // and a single nibble is enough. Thus the hex name is not being truncated
    embed_u8 nib[6];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (nib), .src = (BASE), .bytes = (EMBED_SIZEOF(nib)));
    nib[5] ^= 0xF0u;
    char out[PROTOCORE_UUID_STR_LEN];
    uuid_of(nib, out);
    TEST_ASSERT_TRUE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (base), .other = (out), .cap = MMGR_CARCER_MAX,
                                  .ci = EMBED_FALSE)) != 0);
}

// The MAC hex is lowercase. Thus a name built with uppercase digits is a different name and would
// yield a different UUID. This pins the case the module names an address in.
void test_the_name_is_lowercase_hex(void)
{
    static const embed_u8 MAC[6] = {0xab, 0xcd, 0xef, 0x01, 0x23, 0x45};
    char lower[PROTOCORE_UUID_STR_LEN];
    char upper[PROTOCORE_UUID_STR_LEN];
    char got[PROTOCORE_UUID_STR_LEN];

    uuid5(NS_DNS, "abcdef012345", 12, lower);
    uuid5(NS_DNS, "ABCDEF012345", 12, upper);
    TEST_ASSERT_TRUE((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (lower), .other = (upper), .cap = MMGR_CARCER_MAX,
                                  .ci = EMBED_FALSE)) != 0); // the two names are not the same name

    uuid_of(MAC, got);
    TEST_ASSERT_EQUAL_STRING(lower, got);
}

// The name of this device comes from its own address.
void test_the_uuid_of_this_device(void)
{
    embed_u8 mac[6] = {0};
    (void)protocore_platform_mac_read(mac);
    char want[PROTOCORE_UUID_STR_LEN];
    char got[PROTOCORE_UUID_STR_LEN];
    uuid_of(mac, want);
    DeviceIdV.args.out = got;
    DeviceId.uuid(device_id_work);
    TEST_ASSERT_EQUAL_STRING(want, got);
}

// With no room for the hash, the name is empty. It is never a name with a part of an old one.
void test_a_full_pool_gives_no_name(void)
{
    static const embed_u8 MAC[6] = {1, 2, 3, 4, 5, 6};
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 64u, protocore_secure_owner());
    TEST_ASSERT_NOT_NULL(taken);
    char out[PROTOCORE_UUID_STR_LEN] = "old";
    DeviceIdV.args.mac = MAC;
    DeviceIdV.args.out = out;
    DeviceId.from_mac(device_id_work);
    guard->buf_release(taken, protocore_secure_owner());
    TEST_ASSERT_EQUAL_STRING("", out);
}
