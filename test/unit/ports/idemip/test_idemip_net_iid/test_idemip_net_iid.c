// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the interface identifiers of the idemIP adapter (src/ports/idemip/idemip_net.c). The peer of
// test/core_setup/hal/host plays the router of the link, and the RAM store of server/storage/mnt_ram keeps the key.
//
// RFC 7217 sec 5 forms each identifier from a secret key, the prefix, the interface and a DAD_Counter. RFC 8064 sec 3
// makes that the default. RFC 7217 sec 6 forms the next address after a duplicate, up to IDEMIP_IID_IDGEN_RETRIES
// times.

#include "host_link.h"
#include "ports/idemip/idemip_net.h"
#include "protocore_net_host.h"
#include "src/idemip.h"

#include "server/storage/filesystem/filesystem.h"
#include "server/storage/mnt/mnt.h"
#include "server/storage/mnt_ram/mnt_ram.h"

#include "memoria_operor/memoria_operor.h"
#include "shared/octets/octets.h"

#include <unity.h>

static embed_u8 suite_mnt_work[16]; // the borrow an entry takes; Mnt never reads it

// The RAM store, mounted and empty.
static void store_mount(void)
{
    MntV.args.backend = MntRam.backend(suite_mnt_work);
    Mnt.mount(suite_mnt_work);
    MntRam.format(suite_mnt_work);
}

// The mount seam holds no store.
static void store_unmount(void)
{
    MntV.args.backend = EMBED_NULL;
    Mnt.mount(suite_mnt_work);
}

void setUp(void)
{
    store_mount();
    host_peer_begin();
}

void tearDown(void)
{
    store_mount();
}

// The key file of the store at its root, for the next call of the accessor.
static void key_path(void)
{
    Fs.mount = "/";
    Fs.begin(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.i32 >= 0);
    Fs.path = (FsPathArgs){.root = Fs.i32, .dir = "/", .name = PROTOCORE_NET_IID_KEY_FILE};
}

// The octets of the key file into @p key, at most IDEMIP_IID_SECRET_BYTES. The count, or -1 where the file is absent.
static long key_read(embed_u8 *key)
{
    key_path();
    Fs.io.buf = key;
    Fs.io.n = IDEMIP_IID_SECRET_BYTES;
    Fs.read_file(protocore_filesystem_span());
    return Fs.len;
}

// The key file holds @p key.
static void key_write(const embed_u8 *key)
{
    key_path();
    Fs.io.wbuf = key;
    Fs.io.n = IDEMIP_IID_SECRET_BYTES;
    Fs.write_file(protocore_filesystem_span());
    TEST_ASSERT_TRUE(Fs.ok);
}

// The link-local address of interface 0 into @p out. Its state, a PROTOCORE_NET_ADDR6_* value, or 0 where it has none.
static embed_u8 link_local_of(protocore_net_ip *out)
{
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        embed_u8 held = 0u;
        if (protocore_net_get_addr6(slot, out, &held) && idemip_ip6_addr_type(out->bytes) == IDEMIP_IP6_TYPE_LINK_LOCAL)
        {
            return held;
        }
    }
    return 0u;
}

// The count of IPv6 addresses of interface 0 in the state @p state, a PROTOCORE_NET_ADDR6_* value.
static unsigned addresses_in(embed_u8 state)
{
    unsigned count = 0u;
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        protocore_net_ip entry;
        embed_u8 held = 0u;
        if (protocore_net_get_addr6(slot, &entry, &held) && held == state)
        {
            count++;
        }
    }
    return count;
}

// The preferred address of interface 0 in the 64-bit prefix @p prefix, into @p out. False where it holds none.
static embed_bool address_of(const embed_u8 *prefix, protocore_net_ip *out)
{
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        embed_u8 held = 0u;
        if (protocore_net_get_addr6(slot, out, &held) && held == PROTOCORE_NET_ADDR6_PREFERRED &&
            protocore_octets_eq(out->bytes, prefix, 8u))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// True where the interface identifiers of @p a and @p b, their last 64 bits, are the same.
static embed_bool same_iid(const protocore_net_ip *a, const protocore_net_ip *b)
{
    return (embed_bool)(protocore_octets_eq(a->bytes + 8, b->bytes + 8, IDEMIP_IID_LEN));
}

// The link goes down and comes up again with @p contends solicitations of another node due. RFC 4862 sec 5.3: each
// address forms again at the new link, and DAD runs on it. The peer answers the next @p contends solicitations of DAD
// with one of its own.
static void relink(unsigned contends)
{
    protocore_host_link_set_up(EMBED_FALSE);
    host_peer_advance(500u);
    host_peer_dad_contend(contends);
    protocore_host_link_set_up(EMBED_TRUE);
    host_peer_advance(10000u);
}

/** @brief The RFC 2464 sec 4 identifier of the MAC 02:00:00:00:00:01 of the host link, its U/L bit inverted. */
static const embed_u8 s_eui64[IDEMIP_IID_LEN] = {0x00u, 0x00u, 0x00u, 0xFFu, 0xFEu, 0x00u, 0x00u, 0x01u};

// RFC 8064 sec 3: a node does not form its identifier from the link-layer address by default.
void test_the_link_local_identifier_is_not_the_eui64(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local));
    TEST_ASSERT_NOT_EQUAL(0, (protocore_octets_eq(link_local.bytes + 8, s_eui64, IDEMIP_IID_LEN) ? 0 : 1));
}

// RFC 7217 sec 5: the Prefix is an input of F(). Thus each prefix, the link-local one too, has an identifier of its
// own.
void test_each_prefix_has_its_own_identifier(void)
{
    static const embed_u8 second_prefix[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_ROUTER2_PREFIX6;
    protocore_net_ip first;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&first));
    host_peer_router2_advertise(IDEMIP_ICMP6_PRF_HIGH);
    host_peer_advance(5000u);
    protocore_net_ip second;
    TEST_ASSERT_TRUE(address_of(second_prefix, &second));
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local));
    TEST_ASSERT_FALSE(same_iid(&first, &second));
    TEST_ASSERT_FALSE(same_iid(&first, &link_local));
    TEST_ASSERT_FALSE(same_iid(&second, &link_local));
}

// RFC 7217 sec 5: the store keeps the secret key. A start of the stack after the first takes it again, and each address
// is the same as before.
void test_a_restart_keeps_each_address(void)
{
    protocore_net_ip global;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global));
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local));
    host_peer_begin();
    protocore_net_ip global_again;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global_again));
    protocore_net_ip link_local_again;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local_again));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(global.bytes, global_again.bytes, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(link_local.bytes, link_local_again.bytes, IDEMIP_IP6_ADDR_LEN);
}

// With no store, the key serves until the next reboot. A start of the stack after the first, in the same boot, takes
// that key again. Thus each address is the same as before.
void test_a_restart_with_no_store_keeps_each_address(void)
{
    store_unmount();
    host_peer_begin();
    protocore_net_ip global;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global));
    host_peer_begin();
    protocore_net_ip global_again;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global_again));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(global.bytes, global_again.bytes, IDEMIP_IP6_ADDR_LEN);
}

// RFC 7217 sec 5: a store that holds no key gets the one that the CSPRNG gave.
void test_the_store_keeps_a_new_key(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    embed_u8 key[IDEMIP_IID_SECRET_BYTES];
    TEST_ASSERT_EQUAL_INT32((long)IDEMIP_IID_SECRET_BYTES, key_read(key));
}

// RFC 7217 sec 5: the key in the store forms the addresses. Another key forms other ones, and the first key forms the
// first ones again.
void test_the_key_in_the_store_forms_the_addresses(void)
{
    embed_u8 first_key[IDEMIP_IID_SECRET_BYTES];
    embed_u8 second_key[IDEMIP_IID_SECRET_BYTES];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = first_key, .val = 0x11u, .bytes = EMBED_SIZEOF(first_key));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = second_key, .val = 0x22u, .bytes = EMBED_SIZEOF(second_key));
    key_write(first_key);
    host_peer_begin();
    protocore_net_ip first;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&first));
    key_write(second_key);
    host_peer_begin();
    protocore_net_ip second;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&second));
    key_write(first_key);
    host_peer_begin();
    protocore_net_ip first_again;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&first_again));
    TEST_ASSERT_FALSE(same_iid(&first, &second));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(first.bytes, first_again.bytes, IDEMIP_IP6_ADDR_LEN);
}

// A store that a mount brings after the start gets the key of this boot at the next pass. A start after that takes it
// from the store, and the addresses are the same as before.
void test_a_later_mount_gets_the_key_of_the_boot(void)
{
    store_unmount();
    host_peer_begin();
    protocore_net_ip global;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global));
    store_mount();
    host_peer_advance(1000u);
    embed_u8 key[IDEMIP_IID_SECRET_BYTES];
    TEST_ASSERT_EQUAL_INT32((long)IDEMIP_IID_SECRET_BYTES, key_read(key));
    host_peer_begin();
    protocore_net_ip global_again;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&global_again));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(global.bytes, global_again.bytes, IDEMIP_IP6_ADDR_LEN);
}

static embed_bool lost_close(int handle)
{
    const protocore_mnt_backend *const ram = MntRam.backend(suite_mnt_work);
    (void)ram->close(handle);
    (void)ram->remove("/" PROTOCORE_NET_IID_KEY_FILE);
    return EMBED_FALSE;
}

// RFC 7217 sec 5: a store can take each octet of the key and lose them at the close. The next pass then writes the key
// again, until the store has it.
void test_a_key_that_the_store_loses_goes_to_it_again(void)
{
    static protocore_mnt_backend store;
    MntRam.format(suite_mnt_work); // no key is there, and thus the first close ends a write
    store = *MntRam.backend(suite_mnt_work);
    store.close = lost_close;
    MntV.args.backend = &store;
    Mnt.mount(suite_mnt_work);
    host_peer_begin();
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_advance(1000u);
    TEST_ASSERT_FALSE(MntRam.backend(suite_mnt_work)->exists("/" PROTOCORE_NET_IID_KEY_FILE));
    store.close = MntRam.backend(suite_mnt_work)->close;
    host_peer_advance(1000u);
    embed_u8 key[IDEMIP_IID_SECRET_BYTES];
    TEST_ASSERT_EQUAL_INT32((long)IDEMIP_IID_SECRET_BYTES, key_read(key));
}

static embed_word g_store_room;

static int full_write(int handle, const void *data, embed_word len)
{
    const embed_word part = len < g_store_room ? len : g_store_room;
    g_store_room -= part;
    return part != 0u ? MntRam.backend(suite_mnt_work)->write(handle, data, part) : 0;
}

// RFC 7217 sec 5: a full store takes a part of the key. That part is no key. The next pass writes the key again, until
// the store has all of it.
void test_a_key_that_does_not_fit_the_store_goes_to_it_again(void)
{
    static protocore_mnt_backend store;
    embed_u8 key[IDEMIP_IID_SECRET_BYTES];
    MntRam.format(suite_mnt_work);
    store = *MntRam.backend(suite_mnt_work);
    store.write = full_write;
    g_store_room = 5u;
    MntV.args.backend = &store;
    Mnt.mount(suite_mnt_work);
    host_peer_begin();
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    TEST_ASSERT_NOT_EQUAL((long)IDEMIP_IID_SECRET_BYTES, key_read(key));
    g_store_room = 1000u;
    host_peer_advance(1000u);
    TEST_ASSERT_EQUAL_INT32((long)IDEMIP_IID_SECRET_BYTES, key_read(key));
}

// RFC 7217 sec 5: a store that a later mount brings can have a key of its own. That key stays, and a start after that
// forms the addresses from it.
void test_a_later_mount_with_a_key_keeps_that_key(void)
{
    embed_u8 key[IDEMIP_IID_SECRET_BYTES];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = key, .val = 0x33u, .bytes = EMBED_SIZEOF(key));
    key_write(key);
    store_unmount();
    host_peer_begin();
    protocore_net_ip boot;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&boot));
    MntV.args.backend = MntRam.backend(suite_mnt_work);
    Mnt.mount(suite_mnt_work);
    host_peer_advance(1000u);
    embed_u8 stays[IDEMIP_IID_SECRET_BYTES];
    TEST_ASSERT_EQUAL_INT32((long)IDEMIP_IID_SECRET_BYTES, key_read(stays));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(key, stays, IDEMIP_IID_SECRET_BYTES);
    host_peer_begin();
    protocore_net_ip stored;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(&stored));
    TEST_ASSERT_FALSE(same_iid(&boot, &stored));
}

// RFC 4862 sec 5.4: DAD runs again when the link comes up again. It tests the link-local address and the address of the
// prefix, and each one becomes preferred again.
void test_dad_runs_again_when_the_link_comes_up(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local));
    embed_u8 nonce[IDEMIP_DAD_NONCE_LEN];
    unsigned with_nonce = 0u;
    const unsigned before = host_peer_dad_solicits(nonce, &with_nonce);
    relink(0u);
    TEST_ASSERT_EQUAL_UINT(before + 2u, host_peer_dad_solicits(nonce, &with_nonce));
    TEST_ASSERT_EQUAL_UINT(2u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
    protocore_net_ip link_local_again;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local_again));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(link_local.bytes, link_local_again.bytes, IDEMIP_IP6_ADDR_LEN);
}

// RFC 7217 sec 6: a duplicate link-local address leaves, and the next DAD_Counter forms another one at once.
void test_a_duplicate_link_local_address_forms_the_next(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local));
    relink(1u);
    protocore_net_ip next;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&next));
    TEST_ASSERT_FALSE(same_iid(&link_local, &next));
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_DUPLICATE));
}

// RFC 7217 sec 6: the last of IDEMIP_IID_IDGEN_RETRIES tries still forms an address.
void test_the_last_retry_forms_an_address(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    relink(IDEMIP_IID_IDGEN_RETRIES);
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_NET_ADDR6_PREFERRED, link_local_of(&link_local));
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_DUPLICATE));
}

// RFC 7217 sec 6: past IDEMIP_IID_IDGEN_RETRIES tries, the node stops. RFC 4862 sec 5.4.5: a duplicate address "MUST
// NOT be assigned to an interface". Here each address has a duplicate at each try. Thus the interface has no address,
// and a later advertisement of the prefix starts no new try.
void test_a_duplicate_past_the_retries_leaves_no_address(void)
{
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    relink(2u * (1u + IDEMIP_IID_IDGEN_RETRIES));
    host_peer_ra_send(0u);
    host_peer_advance(5000u);
    protocore_net_ip link_local;
    TEST_ASSERT_EQUAL_UINT8(0u, link_local_of(&link_local));
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_PREFERRED));
    TEST_ASSERT_EQUAL_UINT(0u, addresses_in(PROTOCORE_NET_ADDR6_TENTATIVE));
}

// RFC 7217 sec 6: a duplicate global address leaves. The next DAD_Counter forms another one, with no new advertisement.
void test_a_duplicate_global_address_forms_the_next(void)
{
    static const embed_u8 prefix[IDEMIP_IP6_ADDR_LEN] = HOST_PEER_ROUTER2_PREFIX6;
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_router2_advertise(IDEMIP_ICMP6_PRF_MEDIUM);
    host_peer_advance(5000u);
    protocore_net_ip first;
    TEST_ASSERT_TRUE(address_of(prefix, &first));
    host_peer_begin();
    TEST_ASSERT_TRUE(host_peer_ipv6_up(EMBED_NULL));
    host_peer_dad_contend(1u);
    host_peer_router2_advertise(IDEMIP_ICMP6_PRF_MEDIUM);
    host_peer_advance(5000u);
    protocore_net_ip next;
    TEST_ASSERT_TRUE(address_of(prefix, &next));
    TEST_ASSERT_FALSE(same_iid(&first, &next));
}
