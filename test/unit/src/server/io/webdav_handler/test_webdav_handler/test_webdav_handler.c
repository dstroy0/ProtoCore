// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "flash_mock.h"
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "server/storage/filesystem/filesystem.h"

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "shared/octets/octets.h"

#include "network_drivers/transport/tcp/tcp.h"
#include "rx_feed.h"
#include <unity.h>

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static const protocore_mnt_backend *davfs;

static void feed_and_handle(embed_u8 slot, const char *req)
{
    push_str(slot, req);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    handle();
}

static void rearm()
{
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    // An idle connection closes, and the clock of a case can jump. Thus the connection is active now.
    conn_pool[0].last_activity_ms = Clock.ms;
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
}

// Move the clock of the server to @p ms. Each connection of the suite has the same block. Thus the idle sweep of one
// ends the others too, and the jump leaves none of them idle.
static void clock_to(embed_u32 ms)
{
    set_millis(ms);
    Clock.millis(Clock.internal);
    for (embed_word conn = 0u; conn < MAX_CONNS; conn++)
    {
        conn_pool[conn].last_activity_ms = Clock.ms;
    }
}

static void tree_put(const char *path, const char *content)
{
    TEST_ASSERT_TRUE(flash_mock_write_text(path, content));
}
static void tree_mkdir(const char *path)
{
    TEST_ASSERT_TRUE(flash_mock_mkdir(path));
}
static embed_bool tree_has(const char *path)
{
    return flash_mock()->exists(path);
}
static embed_bool tree_is_dir(const char *path)
{
    protocore_mnt_stat st;
    return flash_mock()->stat(path, &st) && st.is_dir;
}
static embed_bool tree_content_eq(const char *path, const char *exp)
{
    protocore_mnt_stat st;
    if (!flash_mock()->stat(path, &st) || st.is_dir ||
        st.size != EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (exp), .cap = MMGR_CARCER_MAX))
    {
        return EMBED_FALSE;
    }
    char buf[512];
    if (st.size >= EMBED_SIZEOF(buf))
    {
        return EMBED_FALSE;
    }
    int h = flash_mock()->open(path, PROTOCORE_MNT_READ);
    if (h < 0)
    {
        return EMBED_FALSE;
    }
    int n = flash_mock()->read(h, buf, EMBED_SIZEOF(buf));
    flash_mock()->close(h);
    return (n == (int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (exp), .cap = MMGR_CARCER_MAX) &&
            ((int)protocore_octets_eq(buf, exp, (embed_word)n)))
               ? EMBED_TRUE
               : EMBED_FALSE;
}
static embed_bool protocore_resp_status(int code)
{
    char want[20];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(want), .cap = (embed_word)(EMBED_SIZEOF(want)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("HTTP/1.1 ") - 1u), "HTTP/1.1 "},
                                     MMGR_I64,
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(code))}, .nvals = 1u));
    return ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                              .cap = PROTOCORE_NET_HOST_TXCAP, .other = (want),
                                              .other_cap = MMGR_CARCER_MAX)) != EMBED_NULL;
}

static void populate_src()
{
    tree_mkdir("/dav/src");
    tree_put("/dav/src/a.txt", "alpha");
    tree_put("/dav/src/b.txt", "bravo");
    tree_mkdir("/dav/src/sub");
    tree_put("/dav/src/sub/c.txt", "charlie");
}

void setUp()
{
    clock_to(0u);
    protocore_server_reset();
    for (int i = 0; i < MAX_CONNS; i++)
    {
        conn_pool[i] = (TcpConn){0};
        conn_pool[i].id = (embed_u8)i;
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[i].state,
                   .value = CONN_ACTIVE);
        conn_pool[i].proto = PROTO_HTTP;
        conn_pool[i].pcb = protocore_net_host_pcb();
        HttpConnV.slot = i;
        HttpConn.reset(protocore_http_conn_span());
    }
    Ws.init(protocore_ws_span());
    Sse.init(protocore_sse_span());
    tcp_capture_reset();
    flash_mock_format();
    davfs = flash_mock();
    MntV.args.backend = davfs;
    Mnt.mount(mnt_work);

    flash_mock_mkdir("/dav");
    dav("/dav", davfs, "/dav");
}

void tearDown()
{
    tcp_capture_disable();
}

void test_copy_collection_recursive()
{
    populate_src();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/dst\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_is_dir("/dav/dst"));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/dst/a.txt", "alpha"));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/dst/b.txt", "bravo"));
    TEST_ASSERT_TRUE(tree_is_dir("/dav/dst/sub"));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/dst/sub/c.txt", "charlie"));

    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));
}

void test_copy_collection_depth0_shallow()
{
    populate_src();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/shallow\r\nDepth: 0\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_is_dir("/dav/shallow"));
    TEST_ASSERT_FALSE(tree_has("/dav/shallow/a.txt"));
    TEST_ASSERT_FALSE(tree_has("/dav/shallow/sub"));
}

void test_copy_overwrite_semantics()
{
    populate_src();
    tree_mkdir("/dav/dst");
    tree_put("/dav/dst/stale.txt", "old");

    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/dst\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_FALSE(tree_has("/dav/dst/stale.txt"));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/dst/a.txt", "alpha"));

    rearm();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/dst\r\nOverwrite: F\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(412));
}

void test_move_collection_recursive()
{
    populate_src();
    feed_and_handle(0, "MOVE /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/moved\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/moved/sub/c.txt", "charlie"));
    TEST_ASSERT_FALSE(tree_has("/dav/src"));
    TEST_ASSERT_FALSE(tree_has("/dav/src/sub/c.txt"));
}

// RFC 4918 sec 9.8.5 and sec 9.9.4: a source and a destination that are one resource get a 403. A destination in the
// source, or around it, gets one too. An overwrite removes the destination first. Thus each request here can remove the
// source, and it must not.
void test_a_copy_or_move_onto_its_own_source_keeps_it()
{
    static const char *const REQUESTS[] = {
        "COPY /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\n\r\n",
        "MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\n\r\n",
        "MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/src//a.txt\r\n\r\n",
        "MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/./src/././/a.txt\r\n\r\n",
        "COPY /dav/src/ HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/.\r\n\r\n",
        "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/sub/copy\r\n\r\n",
        "MOVE /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/sub/copy\r\n\r\n",
        "COPY /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/src\r\n\r\n",
        "MOVE /dav/src/sub HTTP/1.1\r\nHost: x\r\nDestination: /dav/src\r\n\r\n",
        "MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav\r\n\r\n",
    };
    populate_src();
    for (embed_word k = 0u; k < EMBED_SIZEOF(REQUESTS) / EMBED_SIZEOF(REQUESTS[0]); k++)
    {
        rearm();
        feed_and_handle(0, REQUESTS[k]);
        TEST_ASSERT_TRUE_MESSAGE(protocore_resp_status(403), REQUESTS[k]);
        TEST_ASSERT_TRUE_MESSAGE(tree_content_eq("/dav/src/a.txt", "alpha"), REQUESTS[k]);
        TEST_ASSERT_TRUE_MESSAGE(tree_content_eq("/dav/src/sub/c.txt", "charlie"), REQUESTS[k]);
        TEST_ASSERT_FALSE_MESSAGE(tree_has("/dav/src/sub/copy"), REQUESTS[k]);
    }
}

// A name that only starts like the source is a different resource.
void test_a_copy_to_a_longer_name_is_a_copy()
{
    populate_src();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/src2\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src2/a.txt", "alpha"));
    rearm();
    feed_and_handle(0, "MOVE /dav/src2 HTTP/1.1\r\nHost: x\r\nDestination: /dav/sr\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/sr/a.txt", "alpha"));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));
}

// A source that does not exist gets a 404. The destination stays as it is.
void test_a_move_with_no_source_keeps_the_destination()
{
    populate_src();
    feed_and_handle(0, "MOVE /dav/nope HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));
    rearm();
    feed_and_handle(0, "COPY /dav/nope HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));
}

// FAT takes two names that differ only in the case of a letter as one file. Thus a COPY between them gets a 403 when
// the destination exists. A MOVE between them changes the name, and removes no file first.
void test_a_name_that_differs_in_case_loses_no_file()
{
    populate_src();
    feed_and_handle(0, "MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/A.TXT\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/A.TXT", "alpha"));
    TEST_ASSERT_FALSE(tree_has("/dav/src/a.txt"));
    rearm();
    feed_and_handle(0, "COPY /dav/src/A.TXT HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    rearm();
    feed_and_handle(0, "COPY /dav/src/A.TXT HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(403));
    rearm();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/SRC/sub/copy\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(403));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/A.TXT", "alpha"));
    // With both names there, the MOVE replaces the destination.
    rearm();
    feed_and_handle(0, "MOVE /dav/src/A.TXT HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));
    TEST_ASSERT_FALSE(tree_has("/dav/src/A.TXT"));
}

void test_delete_collection_recursive()
{
    populate_src();
    feed_and_handle(0, "DELETE /dav/src HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_FALSE(tree_has("/dav/src"));
    TEST_ASSERT_FALSE(tree_has("/dav/src/a.txt"));
    TEST_ASSERT_FALSE(tree_has("/dav/src/sub/c.txt"));
}

void test_propfind_depth0_collection_only()
{
    populate_src();
    feed_and_handle(0, "PROPFIND /dav/src HTTP/1.1\r\nHost: x\r\nDepth: 0\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_TRUE(protocore_resp_status(207));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("/dav/src"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("a.txt"), .other_cap = MMGR_CARCER_MAX)));
}

void test_propfind_depth1_lists_members()
{
    populate_src();
    feed_and_handle(0, "PROPFIND /dav/src HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_TRUE(protocore_resp_status(207));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("a.txt"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("b.txt"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("sub"), .other_cap = MMGR_CARCER_MAX)));
}

void test_mkcol_create_and_conflict()
{
    feed_and_handle(0, "MKCOL /dav/newdir HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_is_dir("/dav/newdir"));

    rearm();
    feed_and_handle(0, "MKCOL /dav/newdir HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(405));
}

void test_delete_single_file()
{
    populate_src();
    feed_and_handle(0, "DELETE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_FALSE(tree_has("/dav/src/a.txt"));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/b.txt", "bravo"));
}

void test_options_advertises_dav()
{
    feed_and_handle(0, "OPTIONS /dav/ HTTP/1.1\r\nHost: x\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_TRUE(protocore_resp_status(200) || protocore_resp_status(204));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("DAV:"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("PROPFIND"), .other_cap = MMGR_CARCER_MAX)));
}

void test_get_file_through_mount()
{
    populate_src();
    feed_and_handle(0, "GET /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("alpha"), .other_cap = MMGR_CARCER_MAX)));
}

static void feed_put(embed_u8 slot, const char *path, const embed_u8 *body, embed_word n)
{
    char hdr[128];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(hdr), .cap = (embed_word)(EMBED_SIZEOF(hdr)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("PUT ") - 1u), "PUT "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u,
                                      (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nHost: x\r\nContent-Length: ") - 1u),
                                      " HTTP/1.1\r\nHost: x\r\nContent-Length: "},
                                     MMGR_U64,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(path)), MMGR_VU64((embed_u64)((unsigned)n))},
        .nvals = 2u));
    push_str(slot, hdr);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    for (embed_word off = 0; off < n;)
    {
        embed_word chunk = n - off > 200 ? 200 : n - off;
        push_bytes(slot, body + off, chunk);
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        off += chunk;
    }
    handle();
}

void test_put_stream_create()
{
    const char *body = "hello world";
    feed_put(0, "/dav/up.txt", (const embed_u8 *)body,
             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/up.txt", "hello world"));
}

void test_put_stream_overwrite()
{
    tree_put("/dav/up.txt", "stale contents");
    const char *body = "new";
    feed_put(0, "/dav/up.txt", (const embed_u8 *)body,
             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/up.txt", "new"));
}

void test_put_empty_buffered()
{
    feed_and_handle(0, "PUT /dav/empty.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_has("/dav/empty.txt"));
}

void test_put_stream_write_fails_507()
{
    flash_mock_fail_after(3); // the name goes in, and the data does not
    static embed_u8 big[2100];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('A'), .bytes = (EMBED_SIZEOF(big)));
    feed_put(0, "/dav/big.txt", big, EMBED_SIZEOF(big));
    TEST_ASSERT_TRUE(protocore_resp_status(507));
}

static embed_bool close_loses(int handle)
{
    (void)flash_mock()->close(handle);
    return EMBED_FALSE;
}

// A store can take each octet of the body and lose them at the close. The client then gets no 201.
void test_put_stream_close_fails_507()
{
    static protocore_mnt_backend store;
    store = *flash_mock();
    store.close = close_loses;
    dav("/two", &store, "/dav");
    rearm();
    feed_put(0, "/two/lost.txt", (const embed_u8 *)"abc", 3u);
    TEST_ASSERT_TRUE(protocore_resp_status(507));
}

void test_put_stream_open_fails_409()
{
    flash_mock_hold_handles();
    const char *body = "abc";
    feed_put(0, "/dav/overflow.txt", (const embed_u8 *)body,
             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX));
    flash_mock_release_handles();
    TEST_ASSERT_TRUE(protocore_resp_status(409));
}

void test_put_stream_traversal_403()
{
    const char *body = "abc";
    feed_put(0, "/dav/../secret", (const embed_u8 *)body,
             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(protocore_resp_status(403));
}

void test_put_stream_begin_declines()
{

    feed_and_handle(0, "POST /dav/x.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc");
    rearm();

    const char *body = "abc";
    feed_put(0, "/nomatch/y.txt", (const embed_u8 *)body,
             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(protocore_resp_status(404));
}

void test_put_stream_abort()
{

    push_str(0, "PUT /dav/ab.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabcd");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_TRUE(tree_has("/dav/ab.txt"));
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());

    TEST_ASSERT_TRUE(tree_has("/dav/ab.txt"));
}

static void feed_put_if(embed_u8 slot, const char *path, const char *if_hdr, const embed_u8 *body, embed_word n)
{
    char hdr[256];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(hdr), .cap = (embed_word)(EMBED_SIZEOF(hdr)),
        .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("PUT ") - 1u), "PUT "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" HTTP/1.1\r\nHost: x\r\nIf: ") - 1u),
                                      " HTTP/1.1\r\nHost: x\r\nIf: "},
                                     MMGR_STR,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\nContent-Length: ") - 1u),
                                      "\r\nContent-Length: "},
                                     MMGR_U64,
                                     {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                                     MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(path)), MMGR_VSTR((const char *)(if_hdr)),
                                    MMGR_VU64((embed_u64)((unsigned)n))},
        .nvals = 3u));
    push_str(slot, hdr);
    HttpConnV.slot = slot;
    HttpConn.parse(protocore_http_conn_span());
    for (embed_word off = 0; off < n;)
    {
        embed_word chunk = n - off > 200 ? 200 : n - off;
        push_bytes(slot, body + off, chunk);
        HttpConnV.slot = slot;
        HttpConn.parse(protocore_http_conn_span());
        off += chunk;
    }
    handle();
}

static embed_bool extract_lock_token(const char *resp, char *out, embed_word cap)
{
    const char *p =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = MMGR_CARCER_MAX,
                                           .other = ("opaquelocktoken:"), .other_cap = MMGR_CARCER_MAX));
    if (!p)
    {
        return EMBED_FALSE;
    }
    const char *e = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (p), .cap = MMGR_CARCER_MAX,
                                                       .byte = (embed_u8)('>')));
    if (!e)
    {
        return EMBED_FALSE;
    }
    embed_word len = (embed_word)(e - p);
    if (len + 1 > cap)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (p), .bytes = (len));
    out[len] = 0;
    return EMBED_TRUE;
}

void test_lock_enforcement()
{
    populate_src();
    feed_and_handle(0, "LOCK /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n<D:lock/>");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    char token[48];
    TEST_ASSERT_TRUE(extract_lock_token(tcp_captured(), token, EMBED_SIZEOF(token)));

    rearm();
    feed_put(0, "/dav/src/a.txt", (const embed_u8 *)"HACKED", 6);
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));

    rearm();
    feed_and_handle(0, "UNLOCK /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nLock-Token: <opaquelocktoken:nope>\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));

    rearm();
    char if_hdr[64];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(if_hdr), .cap = (embed_word)(EMBED_SIZEOF(if_hdr)),
                     .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("(<") - 1u), "(<"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(">)") - 1u), ">)"},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(token))}, .nvals = 1u));
    feed_put_if(0, "/dav/src/a.txt", if_hdr, (const embed_u8 *)"updated", 7);
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "updated"));

    rearm();
    char ltok[64];
    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(ltok), .cap = (embed_word)(EMBED_SIZEOF(ltok)),
                     .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("<") - 1u), "<"},
                                                  MMGR_STR,
                                                  {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(">") - 1u), ">"},
                                                  MMGR_END},
                     .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(token))}, .nvals = 1u));
    char unlock[160];
    ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(unlock), .cap = (embed_word)(EMBED_SIZEOF(unlock)),
        .spec =
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("UNLOCK /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nLock-Token: ") - 1u),
                 "UNLOCK /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nLock-Token: "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\r\n\r\n") - 1u), "\r\n\r\n"},
                MMGR_END},
        .vals = (const mmgr_fval[]){MMGR_VSTR((const char *)(ltok))}, .nvals = 1u));
    feed_and_handle(0, unlock);
    TEST_ASSERT_TRUE(protocore_resp_status(204));

    rearm();
    feed_put(0, "/dav/src/a.txt", (const embed_u8 *)"free", 4);
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "free"));
}

// The bodies of a LOCK request (RFC 4918 sec 9.10.7). The owner is free text, and names no scope.
#define BODY_EXCLUSIVE                                                                                                 \
    "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:owner>shared-pc</D:owner></D:lockinfo>"
#define BODY_SHARED "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:shared/></D:lockscope></D:lockinfo>"

static char s_ask[BODY_BUF_SIZE + 600];

// Send the request that the texts of @p parts make, up to a EMBED_NULL, on a connection that is ready for one.
static void ask(const char *const *parts)
{
    embed_word at = 0u;
    for (embed_word k = 0u; parts[k] != EMBED_NULL; k++)
    {
        at += EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = s_ask + at, .src = parts[k],
                         .cap = EMBED_SIZEOF(s_ask) - at);
    }
    TEST_ASSERT_TRUE(at + 1u < EMBED_SIZEOF(s_ask));
    rearm();
    feed_and_handle(0, s_ask);
}

// Lock @p path with the lockinfo @p body, and give the token of the answer. @p extra holds more header lines.
static void lock_path(const char *path, const char *extra, const char *body, char *token, embed_word cap)
{
    char length[24];
    EMBED_CALL(numer.build, NumerosCfg, .out = length, .cap = EMBED_SIZEOF(length),
               .spec = (const mmgr_field[]){MMGR_I64, MMGR_END},
               .vals = (const mmgr_fval[]){MMGR_VI64(
                   (embed_i64)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = body, .cap = MMGR_CARCER_MAX))},
               .nvals = 1u);
    ask((const char *const[]){"LOCK ", path, " HTTP/1.1\r\nHost: x\r\n", extra, "Content-Length: ", length, "\r\n\r\n",
                              body, EMBED_NULL});
    token[0] = '\0';
    (void)extract_lock_token(tcp_captured(), token, cap);
}

// True when the last answer has @p text in it.
static embed_bool answer_has(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = tcp_captured(), .cap = PROTOCORE_NET_HOST_TXCAP,
                      .other = text, .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE);
}

// Sec 7: a request that changes a locked resource gets a 423 without the token, and passes with it.
void test_each_write_method_obeys_a_lock()
{
    static const char *const DENIED[][2] = {
        {"DELETE /dav/src/a.txt", ""},
        {"MOVE /dav/src/a.txt", "Destination: /dav/gone\r\n"},
        {"MOVE /dav/src/b.txt", "Destination: /dav/src/a.txt\r\n"},
        {"COPY /dav/src/b.txt", "Destination: /dav/src/a.txt\r\n"},
        {"PUT /dav/src/a.txt", "Content-Length: 0\r\n"},
        {"MKCOL /dav/src/a.txt", ""},
        {"LOCK /dav/src/a.txt", "Content-Length: 78\r\n"},
    };
    char token[48];
    populate_src();
    lock_path("/dav/src/a.txt", "", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_TRUE(answer_has("<D:exclusive/>"));
    for (embed_word k = 0u; k < EMBED_SIZEOF(DENIED) / EMBED_SIZEOF(DENIED[0]); k++)
    {
        const char *const body = k == 6u ? BODY_SHARED : "";
        ask((const char *const[]){DENIED[k][0], " HTTP/1.1\r\nHost: x\r\n", DENIED[k][1], "\r\n", body, EMBED_NULL});
        TEST_ASSERT_TRUE_MESSAGE(protocore_resp_status(423), DENIED[k][0]);
        TEST_ASSERT_TRUE_MESSAGE(tree_content_eq("/dav/src/a.txt", "alpha"), DENIED[k][0]);
        TEST_ASSERT_TRUE_MESSAGE(tree_content_eq("/dav/src/b.txt", "bravo"), DENIED[k][0]);
    }
    ask((const char *const[]){"DELETE /dav/src//a.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    ask((const char *const[]){"COPY /dav/src/b.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/a.txt\r\nIf: (<", token,
                              ">)\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "bravo"));
}

// Sec 9.6.1: a DELETE or a MOVE of a collection takes its members too. Thus the lock of a member stops it, and so does
// an overwrite. The request passes when its If header has the token.
void test_the_lock_of_a_member_stops_a_change_of_its_collection()
{
    char first[48];
    populate_src();
    lock_path("/dav/src/sub/c.txt", "", BODY_EXCLUSIVE, first, EMBED_SIZEOF(first));
    ask((const char *const[]){"DELETE /dav/src HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    ask((const char *const[]){"MOVE /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/new\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    tree_mkdir("/dav/other");
    ask((const char *const[]){"COPY /dav/other HTTP/1.1\r\nHost: x\r\nDestination: /dav/src\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/sub/c.txt", "charlie"));

    // The lock of a member does not stop a change of another member.
    ask((const char *const[]){"DELETE /dav/src/b.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));

    ask((const char *const[]){"DELETE /dav/src HTTP/1.1\r\nHost: x\r\nIf: (<", first, ">)\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_FALSE(tree_has("/dav/src"));

    // Sec 9.6: the locks of a removed resource go with it. Thus a new file of the name has no lock.
    populate_src();
    ask((const char *const[]){"DELETE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));
}

// Sec 7.6: a MOVE does not take the lock to the new name. The old name is free then.
void test_a_move_leaves_no_lock_behind()
{
    char token[48];
    populate_src();
    lock_path("/dav/src/a.txt", "", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    ask((const char *const[]){"MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/moved\r\nIf: (<", token,
                              ">)\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    ask((const char *const[]){"DELETE /dav/moved HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    ask((const char *const[]){"MKCOL /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(201));
}

// Sec 7.4: a lock with Depth 0 on a collection guards the list of its members, and not their contents.
void test_a_depth_0_lock_guards_the_members_of_a_collection()
{
    static const char *const DENIED[] = {
        "DELETE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n",
        "MKCOL /dav/src/new HTTP/1.1\r\nHost: x\r\n\r\n",
        "PUT /dav/src/new HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
        "MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/moved\r\n\r\n",
        "COPY /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/src/new\r\n\r\n",
        "LOCK /dav/src/new HTTP/1.1\r\nHost: x\r\nContent-Length: 78\r\n\r\n" BODY_SHARED,
    };
    char token[48];
    populate_src();
    lock_path("/dav/src/", "Depth: 0\r\n", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_TRUE(answer_has("<D:depth>0</D:depth>"));
    for (embed_word k = 0u; k < EMBED_SIZEOF(DENIED) / EMBED_SIZEOF(DENIED[0]); k++)
    {
        ask((const char *const[]){DENIED[k], EMBED_NULL});
        TEST_ASSERT_TRUE_MESSAGE(protocore_resp_status(423), DENIED[k]);
        TEST_ASSERT_FALSE_MESSAGE(tree_has("/dav/src/new"), DENIED[k]);
    }
    rearm();
    feed_put(0, "/dav/src/new", (const embed_u8 *)"text", 4);
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    TEST_ASSERT_FALSE(tree_has("/dav/src/new"));
    rearm();
    feed_put(0, "/dav/src/a.txt", (const embed_u8 *)"text", 4);
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "text"));
}

// Sec 9.10.2: a LOCK with no body refreshes the lock that its If header names. Sec 9.10.6: with a token that names no
// lock of the resource, it gets a 412 and takes no new lock.
void test_a_lock_refresh_needs_the_token_of_the_resource()
{
    char token[48];
    populate_src();
    lock_path("/dav/src/a.txt", "Depth: 0\r\n", BODY_SHARED, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    clock_to(3000u * 1000u);
    ask((const char *const[]){"LOCK /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nIf: (<", token, ">)\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_TRUE(answer_has(token));
    TEST_ASSERT_TRUE(answer_has("<D:shared/>"));
    TEST_ASSERT_TRUE(answer_has("<D:depth>0</D:depth>"));

    ask((const char *const[]){"LOCK /dav/src/b.txt HTTP/1.1\r\nHost: x\r\nIf: (<", token, ">)\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(412));
    ask((const char *const[]){"LOCK /dav/src/b.txt HTTP/1.1\r\nHost: x\r\nIf: (<opaquelocktoken:no>)\r\n\r\n",
                              EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(412));
    ask((const char *const[]){"LOCK /dav/src/b.txt HTTP/1.1\r\nHost: x\r\nIf: ([\"etag\"])\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(412));
    ask((const char *const[]){"LOCK /dav/src/b.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(400));
    ask((const char *const[]){"DELETE /dav/src/b.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));

    // The first time of the lock is over, and the new one is not.
    clock_to(3700u * 1000u);
    rearm();
    feed_put(0, "/dav/src/a.txt", (const embed_u8 *)"text", 4);
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    // Sec 6.6: the lock ends with its time. The first request after that can be a PUT.
    clock_to(6700u * 1000u);
    rearm();
    feed_put(0, "/dav/src/a.txt", (const embed_u8 *)"text", 4);
    TEST_ASSERT_TRUE(protocore_resp_status(204));
}

// Sec 9.10.4: a LOCK of a name with no resource makes an empty file, and gives a 201. With no parent it gives a 409.
void test_a_lock_of_a_new_name_makes_an_empty_file()
{
    char token[48];
    lock_path("/dav/new.txt", "", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/new.txt", ""));
    ask((const char *const[]){"DELETE /dav/new.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(423));

    lock_path("/dav/no/new.txt", "", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(409));
    tree_mkdir("/dav/no");
    lock_path("/dav/no/new.txt", "", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(201));
}

// Sec 9.10.3: the Depth of a LOCK is 0 or infinity. Sec 9.10.5: two shared locks can be on one resource. A lockinfo
// that has no whole lockscope asks for an exclusive lock.
void test_the_scope_and_the_depth_of_a_lock()
{
    char token[48];
    char other[48];
    populate_src();
    lock_path("/dav/src", "Depth: 1\r\n", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(400));
    lock_path("/dav/src", "", BODY_SHARED, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_TRUE(answer_has("<D:depth>infinity</D:depth>"));
    lock_path("/dav/src/a.txt", "", BODY_SHARED, other, EMBED_SIZEOF(other));
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    lock_path("/dav/src/a.txt", "", BODY_EXCLUSIVE, other, EMBED_SIZEOF(other));
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    lock_path("/dav/one", "", "<D:lockscope>shared", other, EMBED_SIZEOF(other));
    TEST_ASSERT_TRUE(answer_has("<D:exclusive/>"));
    lock_path("/dav/two", "", "shared", other, EMBED_SIZEOF(other));
    TEST_ASSERT_TRUE(answer_has("<D:exclusive/>"));
}

// Sec 9.11.1: an UNLOCK with no token gets a 400. A token that names no lock of the resource gets a 409, and the lock
// stays.
void test_an_unlock_needs_the_token_of_the_resource()
{
    static const char *const BAD[] = {"nothing", "<opaquelocktoken:1",
                                      "<opaquelocktoken:0123456789012345678901234567890123456789>"};
    char token[48];
    populate_src();
    lock_path("/dav/src/a.txt", "", BODY_EXCLUSIVE, token, EMBED_SIZEOF(token));
    ask((const char *const[]){"UNLOCK /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(400));
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        ask((const char *const[]){"UNLOCK /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nLock-Token: ", BAD[k], "\r\n\r\n",
                                  EMBED_NULL});
        TEST_ASSERT_TRUE_MESSAGE(protocore_resp_status(400), BAD[k]);
    }
    ask((const char *const[]){"UNLOCK /dav/src/b.txt HTTP/1.1\r\nHost: x\r\nLock-Token: <", token, ">\r\n\r\n",
                              EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(409));
    ask((const char *const[]){"DELETE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(423));
}

// Sec 10.3: the Destination is a whole URL, and it is longer than the value field of a header. The server takes each
// character of it, also when the header table is full. A value past its buffer gets a 400, and changes nothing.
void test_a_long_destination_names_its_whole_path()
{
    static const char LONG[] = "/dav/a-name-with-more-characters-than-a-header-value-field-of-the-parser.txt";
    static char past[PROTOCORE_DAV_DESTINATION_CAP + 1u];
    populate_src();
    ask((const char *const[]){"COPY /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: http://device.example:8080",
                              LONG, " \t\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq(LONG, "alpha"));

    ask((const char *const[]){
        "MOVE /dav/src/b.txt HTTP/1.1\r\nHost: x\r\n1: 1\r\n2: 2\r\n3: 3\r\n4: 4\r\n5: 5\r\n6: 6\r\n",
        "7: 7\r\n8: 8\r\ndestination: ", LONG, "\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq(LONG, "bravo"));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = past, .val = (embed_u8)'n', .bytes = EMBED_SIZEOF(past) - 1u);
    past[EMBED_SIZEOF(past) - 1u] = '\0';
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = past, .src = "/dav/", .bytes = 5u);
    ask((const char *const[]){"MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: ", past, "\r\n\r\n",
                              EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(400));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));

    ask((const char *const[]){"MOVE /dav/src/a.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/x%00y\r\n\r\n",
                              EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(400));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));
}

// Sec 10.4: an If header can have the URL of the resource before its list, and more tokens than one. A DELETE of a
// collection needs the token of each lock in it.
void test_a_long_if_header_gives_each_token()
{
    char first[48];
    char second[48];
    populate_src();
    lock_path("/dav/src/sub/c.txt", "", BODY_EXCLUSIVE, first, EMBED_SIZEOF(first));
    lock_path("/dav/src/a.txt", "", BODY_EXCLUSIVE, second, EMBED_SIZEOF(second));
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    ask((const char *const[]){"DELETE /dav/src HTTP/1.1\r\nHost: x\r\nIf: (<", first, ">)\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    ask((const char *const[]){"DELETE /dav/src HTTP/1.1\r\nHost: x\r\nIf: <http://device.example/dav/src/sub/c.txt> (<",
                              first, ">) <http://device.example/dav/src/a.txt> (<", second, ">)\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_FALSE(tree_has("/dav/src"));
}

// RFC 4918 sec 8.3: a URL has the escape of each octet that a path cannot have. Each method reads one name from it, and
// the list gives a URL that names the same file.
void test_a_name_with_escapes_is_one_file()
{
    rearm();
    feed_put(0, "/dav/my%20file.txt", (const embed_u8 *)"text", 4);
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/my file.txt", "text"));
    ask((const char *const[]){"MOVE /dav/my%20file.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/50%25%20off\r\n\r\n",
                              EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/50% off", "text"));
    ask((const char *const[]){"GET /dav/50%25%20off HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    ask((const char *const[]){"MKCOL /dav/a%20b HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    ask((const char *const[]){"PROPFIND /dav HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(answer_has("<D:href>/dav/50%25%20off</D:href>"));
    TEST_ASSERT_TRUE(answer_has("<D:href>/dav/a%20b/</D:href>"));

    static const char *const BAD[][2] = {{"%zz", "400"}, {"a%00b", "400"}, {"a%", "400"}, {"%2e%2E/secret", "403"}};
    for (embed_word k = 0u; k < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); k++)
    {
        ask((const char *const[]){"DELETE /dav/", BAD[k][0], " HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
        TEST_ASSERT_TRUE_MESSAGE(answer_has(BAD[k][1]), BAD[k][0]);
    }
}

// Sec 9.1: the list has each member. The longest name has an escape for each octet of it.
void test_a_list_has_the_longest_name()
{
    static const char LONG[] = "/dav/%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%";
    tree_put(LONG, "x");
    tree_put("/dav/z.txt", "x");
    ask((const char *const[]){"PROPFIND /dav HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(207));
    TEST_ASSERT_TRUE(answer_has("<D:href>/dav/z.txt</D:href>"));
    TEST_ASSERT_TRUE(answer_has("%25%25%25%25%25</D:href>"));
}

void test_webdav_error_paths()
{
    feed_and_handle(0, "DELETE /dav/nope HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));

    rearm();
    populate_src();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(400));

    rearm();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /other/x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(502));

    rearm();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/../x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(403));

    rearm();
    feed_and_handle(0, "COPY /dav/gone HTTP/1.1\r\nHost: x\r\nDestination: /dav/x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));

    rearm();
    tree_mkdir("/dav/mvdst");
    feed_and_handle(0, "MOVE /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/mvdst\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(204));

    rearm();
    feed_and_handle(0, "PROPFIND /dav/nope HTTP/1.1\r\nHost: x\r\nDepth: 0\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));

    rearm();
    populate_src();
    feed_and_handle(0, "PROPFIND /dav/src HTTP/1.1\r\nHost: x\r\nDepth: infinity\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(403));
}

void test_webdav_deep_tree_rejected()
{
    char p[300];
    int off = ((int)EMBED_CALL(
        numer.build, NumerosCfg, .out = (char *)(p), .cap = (embed_word)(EMBED_SIZEOF(p)),
        .spec =
            (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/dav/deep") - 1u), "/dav/deep"}, MMGR_END},
        .vals = EMBED_NULL, .nvals = 0u));
    tree_mkdir(p);
    for (int i = 0; i < 10; i++)
    {
        off += ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(p + off), .cap = (embed_word)(EMBED_SIZEOF(p) - off),
            .spec =
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/l") - 1u), "/l"}, MMGR_I64, MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        tree_mkdir(p);
    }
    feed_and_handle(0, "DELETE /dav/deep HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(403));
    TEST_ASSERT_TRUE(tree_has("/dav/deep"));

    rearm();
    feed_and_handle(0, "COPY /dav/deep HTTP/1.1\r\nHost: x\r\nDestination: /dav/dcopy\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));
}

// The count of @p text in the last answer.
static unsigned answer_count(const char *text)
{
    const embed_word step = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX);
    const char *at = tcp_captured();
    unsigned count = 0u;
    while (at != EMBED_NULL)
    {
        at = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = at, .cap = PROTOCORE_NET_HOST_TXCAP, .other = text,
                        .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE);
        if (at != EMBED_NULL)
        {
            count++;
            at += step;
        }
    }
    return count;
}

// Run the server until the list is out. A list goes out in parts, as the send window opens.
static void list_to_its_end(void)
{
    for (unsigned pass = 0u; pass < 64u && !answer_has("</D:multistatus>"); pass++)
    {
        handle();
    }
}

void test_webdav_propfind_and_proppatch()
{
    tree_mkdir("/dav/big");
    for (int i = 0; i < 40; i++)
    {
        char p[64];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(p), .cap = (embed_word)(EMBED_SIZEOF(p)),
            .spec = (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/dav/big/f") - 1u), "/dav/big/f"},
                                         {MMGR_FK_DEC, 2u, 0u, EMBED_NULL},
                                         {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".txt") - 1u), ".txt"},
                                         MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VDEC((embed_u32)(i))}, .nvals = 1u));
        tree_put(p, "x");
    }
    feed_and_handle(0, "PROPFIND /dav/big HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n");
    list_to_its_end();
    TEST_ASSERT_TRUE(protocore_resp_status(207));
    TEST_ASSERT_EQUAL_UINT(41u, answer_count("<D:href>"));

    rearm();
    tree_put("/dav/file.txt", "data");
    feed_and_handle(0, "PROPPATCH /dav/file.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(207));

    rearm();
    feed_and_handle(0, "PROPPATCH /dav/nope HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));
}

// Makes @p files files in @p dir. Each name is the letter of the file, @p width times.
static void populate_letters(const char *dir, unsigned files, embed_word width)
{
    char path[160];
    const embed_word at = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = path, .src = dir, .cap = EMBED_SIZEOF(path));
    TEST_ASSERT_TRUE(at + width + 1u < EMBED_SIZEOF(path));
    path[at] = '/';
    path[at + 1u + width] = '\0';
    for (unsigned file = 0u; file < files; file++)
    {
        // Explicit cast narrows a letter
        EMBED_CALL(memor.set, MemoriaCfg, .dst = path + at + 1u, .val = (embed_u8)('a' + file), .bytes = width);
        tree_put(path, "x");
    }
}

// The octets of the list go out in as many parts as the send window needs. Each entry is whole, and the document too.
void test_a_long_list_goes_out_as_the_window_opens()
{
    tree_mkdir("/dav/long");
    populate_letters("/dav/long", 26u, 120u);
    ask((const char *const[]){"PROPFIND /dav/long HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n", EMBED_NULL});
    list_to_its_end();
    TEST_ASSERT_TRUE(protocore_resp_status(207));
    TEST_ASSERT_TRUE(answer_has("</D:multistatus>"));
    TEST_ASSERT_EQUAL_UINT(27u, answer_count("</D:response>"));
}

// A client goes away in the middle of a list. The directory closes then, and thus the handles do not run out.
void test_a_list_that_loses_its_client_closes_the_directory()
{
    tree_mkdir("/dav/long");
    populate_letters("/dav/long", 26u, 120u);
    for (unsigned round = 0u; round < PROTOCORE_MNT_MAX_OPEN + 2u; round++)
    {
        rearm();
        host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_TRUE); // no ACK comes, and the list stops
        feed_and_handle(0, "PROPFIND /dav/long HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n");
        TEST_ASSERT_TRUE(protocore_resp_holds_slot(0));
        TEST_ASSERT_FALSE(answer_has("</D:multistatus>"));
        host_peer_hold(host_peer_conn_of(conn_pool[0].pcb), EMBED_FALSE);
        EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state,
                   .value = CONN_CLOSING);
        chunk_send_pump(0);
        TEST_ASSERT_FALSE(protocore_resp_holds_slot(0));
    }
    // Each handle of the store is free.
    int handles[PROTOCORE_MNT_MAX_OPEN];
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        handles[i] = flash_mock()->opendir("/");
        TEST_ASSERT_TRUE(handles[i] >= 0);
    }
    for (int i = 0; i < PROTOCORE_MNT_MAX_OPEN; i++)
    {
        flash_mock()->close(handles[i]);
    }
}

// A collection that the file system cannot open now is still there. Thus the answer is not a 404.
void test_a_collection_that_does_not_open_gets_a_503()
{
    populate_src();
    flash_mock_hold_handles();
    ask((const char *const[]){"PROPFIND /dav/src HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(503));
    flash_mock_release_handles();
    ask((const char *const[]){"PROPFIND /dav/src HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(207));
}

// A PROPPATCH whose properties do not fit in the answer changes nothing, and gets a 507.
void test_a_proppatch_with_too_many_properties_gets_a_507()
{
    static char body[BODY_BUF_SIZE];
    char length[24];
    embed_word at = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = body, .src = "<D:prop>", .cap = EMBED_SIZEOF(body));
    const embed_word width = (EMBED_SIZEOF(body) - 32u) / PROTOCORE_WEBDAV_MAX_PROPS;
    for (unsigned prop = 0u; prop < PROTOCORE_WEBDAV_MAX_PROPS; prop++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = body + at, .val = 'p', .bytes = width);
        body[at] = '<';
        body[at + width - 2u] = '/';
        body[at + width - 1u] = '>';
        at += width;
    }
    at +=
        EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = body + at, .src = "</D:prop>", .cap = EMBED_SIZEOF(body) - at);
    EMBED_CALL(numer.build, NumerosCfg, .out = length, .cap = EMBED_SIZEOF(length),
               .spec = (const mmgr_field[]){MMGR_I64, MMGR_END}, .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)at)},
               .nvals = 1u);
    tree_put("/dav/file.txt", "data");
    ask((const char *const[]){"PROPPATCH /dav/file.txt HTTP/1.1\r\nHost: x\r\nContent-Length: ", length, "\r\n\r\n",
                              body, EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(507));
}

// A second store, which counts the files that it opens.
static protocore_mnt_backend s_second;
static unsigned s_second_opens;

static int second_open(const char *path, int mode)
{
    s_second_opens++;
    return flash_mock()->open(path, mode);
}

// A mount names its store. A PUT and a GET use that store. A lock is on a resource of one store, and the same path in
// another store has no lock.
void test_a_mount_uses_the_store_that_it_names()
{
    static const embed_u8 BODY[] = "abc";
    s_second = *flash_mock();
    s_second.open = second_open;
    s_second_opens = 0u;
    dav("/two", &s_second, "/dav");
    rearm();
    feed_put(0, "/dav/a.txt", BODY, EMBED_SIZEOF(BODY) - 1u);
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_EQUAL_UINT(0u, s_second_opens);
    rearm();
    feed_put(0, "/two/b.txt", BODY, EMBED_SIZEOF(BODY) - 1u);
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_EQUAL_UINT(1u, s_second_opens);
    ask((const char *const[]){"GET /two/b.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_TRUE(answer_has("abc"));
    TEST_ASSERT_EQUAL_UINT(2u, s_second_opens);

    char token[PROTOCORE_DAV_LOCK_TOKEN_MAX];
    lock_path("/dav/a.txt", "", BODY_SHARED, token, EMBED_SIZEOF(token));
    TEST_ASSERT_TRUE(token[0] != '\0');
    rearm();
    feed_put(0, "/dav/a.txt", BODY, EMBED_SIZEOF(BODY) - 1u);
    TEST_ASSERT_TRUE(protocore_resp_status(423));
    rearm();
    feed_put(0, "/two/a.txt", BODY, EMBED_SIZEOF(BODY) - 1u);
    TEST_ASSERT_TRUE(protocore_resp_status(204));
}

// A mount with an interface filter answers only on that interface, also for a PUT whose body streams.
void test_a_mount_of_one_interface_answers_there_only()
{
    static const embed_u8 BODY[] = "abc";
    HttpRoutes.at(protocore_http_route_span(), 0)->iface_filter = PROTOCORE_IF_WIFI_AP;
    tree_put("/dav/f.txt", "data");
    rearm();
    conn_pool[0].iface = PROTOCORE_IF_WIFI_STA;
    feed_and_handle(0, "GET /dav/f.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));
    rearm();
    conn_pool[0].iface = PROTOCORE_IF_WIFI_STA;
    feed_put(0, "/dav/new.txt", BODY, EMBED_SIZEOF(BODY) - 1u);
    TEST_ASSERT_TRUE(protocore_resp_status(404));
    TEST_ASSERT_FALSE(tree_has("/dav/new.txt"));
    rearm();
    conn_pool[0].iface = PROTOCORE_IF_WIFI_AP;
    feed_put(0, "/dav/new.txt", BODY, EMBED_SIZEOF(BODY) - 1u);
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/new.txt", "abc"));
}

// A mount prefix past the longest path takes no route. The mounts after it work.
void test_a_prefix_past_the_longest_path_takes_no_route()
{
    static char prefix[MAX_PATH_LEN + 1u];
    const embed_u8 before = HttpRoutes.count(protocore_http_route_span());
    EMBED_CALL(memor.set, MemoriaCfg, .dst = prefix, .val = 'p', .bytes = MAX_PATH_LEN);
    prefix[0] = '/';
    dav(prefix, davfs, "/dav");
    prefix[MAX_PATH_LEN - 1u] = '\0'; // it fits, but its '*' does not
    dav(prefix, davfs, "/dav");
    TEST_ASSERT_EQUAL_UINT8(before, HttpRoutes.count(protocore_http_route_span()));
    dav("/after", davfs, "/dav");
    tree_put("/dav/f.txt", "data");
    ask((const char *const[]){"GET /after/f.txt HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(200));
}

// A request target with no path at all is malformed, also on a mount at the root.
void test_a_target_with_no_path_gets_a_400()
{
    dav("", davfs, "/dav");
    ask((const char *const[]){"PROPFIND ?x HTTP/1.1\r\nHost: x\r\nDepth: 0\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(400));
}

// A name with a '.' at its end is not the name of its collection.
void test_a_name_can_end_with_a_dot()
{
    tree_put("/dav/end.", "dot");
    ask((const char *const[]){"GET /dav/end. HTTP/1.1\r\nHost: x\r\n\r\n", EMBED_NULL});
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_TRUE(answer_has("dot"));
}

void test_webdav_copy_fs_table_full()
{
    tree_put("/dav/f.txt", "data");
    tree_mkdir("/dav/d");
    flash_mock_fail_after(0);
    feed_and_handle(0, "COPY /dav/f.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/fc\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));

    rearm();
    feed_and_handle(0, "COPY /dav/d HTTP/1.1\r\nHost: x\r\nDestination: /dav/dc\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));
}

void test_webdav_get_put_dest_edges()
{
    feed_and_handle(0, "GET /dav/missing.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));

    rearm();
    feed_and_handle(0, "HEAD /dav/missing.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));

    rearm();
    tree_mkdir("/dav/adir");
    feed_and_handle(0, "GET /dav/adir HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(405));

    rearm();
    tree_put("/dav/f.txt", "hi");
    feed_and_handle(0, "COPY /dav/f.txt HTTP/1.1\r\nHost: x\r\nDestination: /dav/g.txt/\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_has("/dav/g.txt"));

    rearm();
    flash_mock_fail_after(0);
    feed_and_handle(0, "PUT /dav/newfile.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));
}

void test_webdav_copy_dest_path_too_long_414()
{

    static char longroot[241];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (longroot), .val = (embed_u8)('r'), .bytes = (EMBED_SIZEOF(longroot) - 1));
    longroot[0] = '/';
    longroot[EMBED_SIZEOF(longroot) - 1] = '\0';
    dav("/d2", davfs, longroot);

    char req[128];

    ((int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(req), .cap = (embed_word)(EMBED_SIZEOF(req)),
                     .spec =
                         (const mmgr_field[]){
                             {MMGR_FK_LIT, 0u,
                              (embed_u16)(EMBED_SIZEOF("COPY /d2/s HTTP/1.1\r\nHost: x\r\nDestination: "
                                                       "/d2/destination_file_name.txt\r\n\r\n") -
                                          1u),
                              "COPY /d2/s HTTP/1.1\r\nHost: x\r\nDestination: /d2/destination_file_name.txt\r\n\r\n"},
                             MMGR_END},
                     .vals = EMBED_NULL, .nvals = 0u));
    feed_and_handle(0, req);
    TEST_ASSERT_TRUE(protocore_resp_status(414));
}

void test_webdav_recursive_open_failure()
{

    tree_put("/dav/locked.txt", "data");
    flash_mock_fail_after(0);
    feed_and_handle(0, "DELETE /dav/locked.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(403));
    flash_mock_no_failure();
    TEST_ASSERT_TRUE(tree_has("/dav/locked.txt"));

    rearm();
    populate_src();
    flash_mock_fail_after(0);
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/cdst\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));
    flash_mock_no_failure();
}

void test_webdav_source_path_too_long_414()
{
    static char longroot[255];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (longroot), .val = (embed_u8)('r'), .bytes = (EMBED_SIZEOF(longroot) - 1));
    longroot[0] = '/';
    longroot[EMBED_SIZEOF(longroot) - 1] = '\0';
    dav("/d3", davfs, longroot);
    feed_and_handle(0, "GET /d3/x HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(414));
}

void test_webdav_dav_wildcard_and_route_full()
{

    dav("/w*", davfs, "/w");
    tree_put("/w/f.txt", "hi");
    feed_and_handle(0, "GET /w/f.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));

    rearm();
    for (int i = 0; i < MAX_ROUTES; i++)
    {
        char p[16];
        ((int)EMBED_CALL(
            numer.build, NumerosCfg, .out = (char *)(p), .cap = (embed_word)(EMBED_SIZEOF(p)),
            .spec =
                (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("/r") - 1u), "/r"}, MMGR_I64, MMGR_END},
            .vals = (const mmgr_fval[]){MMGR_VI64((embed_i64)(i))}, .nvals = 1u));
        dav(p, davfs, "/r");
    }
    dav("/dropped", davfs, "/d");
    feed_and_handle(0, "GET /dropped/x HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));
}

void test_webdav_join_root_variants()
{

    dav("/ts", davfs, "/tsroot/");
    tree_put("/tsroot/f.txt", "hi");
    feed_and_handle(0, "GET /ts/f.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("hi"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm();
    dav("/er", davfs, "");
    tree_put("/f2.txt", "yo");
    feed_and_handle(0, "GET /er/f2.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("yo"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm();
    feed_and_handle(0, "GET /er HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(405));

    rearm();
    dav("/nr", davfs, EMBED_NULL);
    tree_put("/n.txt", "nn");
    feed_and_handle(0, "GET /nr/n.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("nn"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_webdav_dav_empty_prefix_mount()
{
    dav("", davfs, "/ep");
    tree_put("/ep/x.txt", "ee");
    feed_and_handle(0, "GET /x.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("ee"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_webdav_method_dispatch_edges()
{
    populate_src();
    feed_and_handle(0, "HEAD /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (tcp_captured()), .cap = PROTOCORE_NET_HOST_TXCAP,
        .other = ("Content-Length: 5"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                        .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("alpha"),
                                                        .other_cap = MMGR_CARCER_MAX)));

    rearm();
    feed_and_handle(0, "BREW /dav/src/a.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(405));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("Allow:"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm();
    tree_put("/dav/e.txt", "old");
    feed_and_handle(0, "PUT /dav/e.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(204));

    rearm();
    feed_and_handle(0, "MOVE /dav/gone HTTP/1.1\r\nHost: x\r\nDestination: /dav/mv\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(404));
    TEST_ASSERT_FALSE(tree_has("/dav/mv"));

    rearm();
    feed_and_handle(0, "MOVE /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/no/parent\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/src/a.txt", "alpha"));

    rearm();
    flash_mock_fail_after(0);
    feed_and_handle(0, "MKCOL /dav/newcol HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(409));
}

void test_webdav_copy_header_edges()
{
    populate_src();

    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: notapath\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(400));

    rearm();
    tree_mkdir("/dav/dst2");
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/dst2\r\nOverwrite: f\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(412));

    rearm();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/dst2\r\nOverwrite: T\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(204));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/dst2/a.txt", "alpha"));

    rearm();
    feed_and_handle(0, "COPY /dav/src HTTP/1.1\r\nHost: x\r\nDestination: /dav/deep1\r\nDepth: 1\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(201));
    TEST_ASSERT_TRUE(tree_content_eq("/dav/deep1/sub/c.txt", "charlie"));
}

void test_webdav_copy_dest_joins_to_root()
{
    dav("/z", davfs, "");
    tree_put("/src.txt", "s");
    feed_and_handle(0, "COPY /z/src.txt HTTP/1.1\r\nHost: x\r\nDestination: /z\r\n\r\n");

    TEST_ASSERT_TRUE(protocore_resp_status(403));
    TEST_ASSERT_TRUE(tree_has("/src.txt"));
}

void test_webdav_propfind_file_and_trailing_slash()
{
    tree_put("/dav/doc.txt", "hello");
    feed_and_handle(0, "PROPFIND /dav/doc.txt HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n");
    const char *r = tcp_captured();
    TEST_ASSERT_TRUE(protocore_resp_status(207));
    TEST_ASSERT_EQUAL_UINT(1u, answer_count("</D:response>"));
    TEST_ASSERT_EQUAL_UINT(1u, answer_count("</D:multistatus>"));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("getcontentlength"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("getcontenttype"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<D:collection/>"), .other_cap = MMGR_CARCER_MAX)));

    rearm();
    tree_mkdir("/dav/col");
    tree_put("/dav/col/m.txt", "m");
    feed_and_handle(0, "PROPFIND /dav/col/ HTTP/1.1\r\nHost: x\r\nDepth: 1\r\n\r\n");
    r = tcp_captured();
    TEST_ASSERT_TRUE(protocore_resp_status(207));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("<D:href>/dav/col/</D:href>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (r), .cap = PROTOCORE_NET_HOST_TXCAP,
                                           .other = ("/dav/col/m.txt"), .other_cap = MMGR_CARCER_MAX)));
}

static void h_plain(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, "text/plain", "plain");
}

void test_webdav_route_scan_skips_non_dav_routes()
{
    on_http("/plain", HTTP_GET, h_plain);
    feed_and_handle(0, "GET /plain HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("plain"),
                                                            .other_cap = MMGR_CARCER_MAX)));

    rearm();
    const char *body = "abc";
    feed_put(0, "/plain", (const embed_u8 *)body,
             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_TRUE(protocore_resp_status(405));
}

void test_webdav_stream_put_abort_without_open()
{
    flash_mock_fail_after(0);
    push_str(0, "PUT /dav/never.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabcd");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    TEST_ASSERT_FALSE(tree_has("/dav/never.txt"));
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    TEST_ASSERT_FALSE(tree_has("/dav/never.txt"));
    flash_mock_no_failure();
}

void test_webdav_status_on_dead_connection()
{
    push_str(0, "UNLOCK /dav/x HTTP/1.1\r\nHost: x\r\n\r\n");
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    conn_pool[0].pcb = EMBED_NULL;
    handle();
    TEST_ASSERT_EQUAL_size_t(0, tcp_captured_len());
}

void test_webdav_status_text_table()
{
    struct
    {
        int code;
        const char *phrase;
    } expect[] = {
        {200, "OK"},
        {201, "Created"},
        {204, "No Content"},
        {206, "Partial Content"},
        {207, "Multi-Status"},
        {301, "Moved Permanently"},
        {302, "Found"},
        {303, "See Other"},
        {304, "Not Modified"},
        {307, "Temporary Redirect"},
        {308, "Permanent Redirect"},
        {400, "Bad Request"},
        {401, "Unauthorized"},
        {403, "Forbidden"},
        {404, "Not Found"},
        {405, "Method Not Allowed"},
        {408, "Request Timeout"},
        {409, "Conflict"},
        {412, "Precondition Failed"},
        {423, "Locked"},
        {502, "Bad Gateway"},
        {413, "Payload Too Large"},
        {414, "URI Too Long"},
        {416, "Range Not Satisfiable"},
        {429, "Too Many Requests"},
        {500, "Internal Server Error"},
        {501, "Not Implemented"},
        {503, "Service Unavailable"},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(expect) / EMBED_SIZEOF(expect[0]); i++)
    {
        HttpV.code = expect[i].code;
        Http.status_text(protocore_http_span());
        TEST_ASSERT_EQUAL_STRING(expect[i].phrase, HttpV.text);
    }

    // A code the table has no phrase for reads "Unknown" and not an empty string. Thus a response
    // line is always well formed.
    static const int unknown[3] = {299, 0, -1};
    for (embed_word i = 0; i < 3u; i++)
    {
        HttpV.code = unknown[i];
        Http.status_text(protocore_http_span());
        TEST_ASSERT_EQUAL_STRING("Unknown", HttpV.text);
    }
}

void test_webdav_join_root_slash_with_empty_subpath()
{
    dav("/ts", davfs, "/tsroot/");
    tree_mkdir("/tsroot");
    tree_put("/tsroot/f.txt", "hi");

    feed_and_handle(0, "GET /ts HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(405));

    rearm();
    feed_and_handle(0, "GET /ts/f.txt HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_TRUE(protocore_resp_status(200));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (tcp_captured()),
                                                            .cap = PROTOCORE_NET_HOST_TXCAP, .other = ("hi"),
                                                            .other_cap = MMGR_CARCER_MAX)));
}

void test_put_stream_error_latches_for_later_chunks()
{

    static embed_u8 big[2600];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (big), .val = (embed_u8)('A'), .bytes = (EMBED_SIZEOF(big)));
    flash_mock_fail_after(3);
    feed_put(0, "/dav/huge.txt", big, EMBED_SIZEOF(big));
    flash_mock_no_failure();
    TEST_ASSERT_TRUE(protocore_resp_status(507));

    protocore_mnt_stat hst;
    if (flash_mock()->stat("/dav/huge.txt", &hst))
    {
        TEST_ASSERT_LESS_OR_EQUAL_UINT64((embed_u64)(PROTOCORE_FLASH_FS_SECTOR * FLASH_MOCK_SECTORS), hst.size);
        TEST_ASSERT_LESS_THAN_UINT64((embed_u64)EMBED_SIZEOF(big), hst.size);
    }
}

void test_protocore_fs_join_seam()
{
    char out[64];

    TEST_ASSERT_TRUE(protocore_fs_join("/a/", "/b", "", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("/a/b", out);

    TEST_ASSERT_TRUE(protocore_fs_join("/a/", "b", "", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("/a/b", out);

    TEST_ASSERT_TRUE(protocore_fs_join("/", "/b", "", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("/b", out);

    TEST_ASSERT_FALSE(protocore_fs_join("/abc/", "def", "", out, 4));
}

void test_protocore_fs_resolve_traversal_and_root_edge()
{
    char out[64];

    TEST_ASSERT_EQUAL_INT(-1, protocore_fs_resolve("/root/", "/a/../b", "", out, EMBED_SIZEOF(out)));

    TEST_ASSERT_EQUAL_INT(0, protocore_fs_resolve("/", "/", "", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("/", out);

    TEST_ASSERT_EQUAL_INT(0, protocore_fs_resolve("/a/", "/", "", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("/a", out);

    TEST_ASSERT_EQUAL_INT(0, protocore_fs_resolve("/a/", "/b", "", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("/a/b", out);

    TEST_ASSERT_EQUAL_INT(-2, protocore_fs_resolve("/abc/", "def", "", out, 4));
}
