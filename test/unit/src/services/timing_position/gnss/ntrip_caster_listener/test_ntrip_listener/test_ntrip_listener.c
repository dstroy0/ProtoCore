// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the listener of the NTRIP caster (ntrip_caster_listener.h). The peer of the host link plays the
// rovers. Each rover opens a connection, asks for a mount or for the source table, and reads what the caster puts on
// the wire.
//
// The forms of a request and of an answer are those of ntrip_caster.h, and its own suite has them. These cases have
// what the listener adds: which mount a rover gets, who gets the corrections, and the end of each connection.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"
#include "server/core/worker/worker.h" // protocore_plain_guard: the pool that a case fills
#include "services/timing_position/gnss/ntrip_caster_listener/ntrip_caster_listener.h"

#include <unity.h>

#define CASTER_PORT 2101u
#define OTHER_PORT 2102u

static const NtripMount BASE1 = {.mountpoint = "BASE1", .identifier = "Roof", .lat_cdeg = 3777, .lon_cdeg = -12242};
static const NtripMount BASE2 = {.mountpoint = "BASE2", .identifier = "Mast", .lat_cdeg = 100, .lon_cdeg = 200};
static embed_u8 g_listener; ///< the id of the listener on CASTER_PORT

static void pass(void)
{
    host_peer_pump();
    service_once(0);
    host_peer_pump();
}

void setUp(void)
{
    protocore_server_reset();
    protocore_ntrip_caster_reset();
    host_peer_begin();
    const embed_i32 id = listen(CASTER_PORT, PROTO_NTRIP_CASTER);
    TEST_ASSERT_GREATER_OR_EQUAL_INT32(0, id);
    g_listener = (embed_u8)id; // explicit cast: a small index
    TEST_ASSERT_GREATER_OR_EQUAL_INT32(0, listen(OTHER_PORT, PROTO_NTRIP_CASTER));
    TEST_ASSERT_TRUE(protocore_ntrip_caster_add_mount(g_listener, &BASE1, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT32(PROTOCORE_OK, proto_begin(EMBED_NULL));
}

void tearDown(void)
{
    stop();
    protocore_platform_host_tasks_reset();
}

static embed_word length_of(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX);
}

// A rover connects to @p port and sends @p request. The capture then has the answer to it alone.
static int rover(embed_u16 port, const char *request)
{
    const int connection = host_peer_connect(port);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, connection);
    pass();
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_UINT(length_of(request), host_peer_send(connection, request, length_of(request)));
    pass();
    return connection;
}

static embed_bool answered(const char *text)
{
    return EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = (const char *)tcp_captured(), .cap = tcp_captured_len() + 1u,
                      .other = text, .other_cap = MMGR_CARCER_MAX);
}

// A rover asks for its mount, gets the answer of its version, and then gets each correction of that mount.
void test_a_rover_streams_its_mount(void)
{
    static const embed_u8 FRAME[] = {0xD3, 0x00, 0x04, 0x4C, 0xE0, 0x00, 0x80, 0xED, 0xED, 0xD6};
    (void)rover(CASTER_PORT, "GET /BASE1 HTTP/1.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("ICY 200 OK\r\n\r\n"));
    TEST_ASSERT_EQUAL_INT(1, protocore_ntrip_caster_subscriber_count("BASE1"));
    tcp_capture_reset();
    TEST_ASSERT_EQUAL_INT(1, protocore_ntrip_caster_broadcast("BASE1", FRAME, EMBED_SIZEOF(FRAME)));
    host_peer_pump();
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(FRAME), tcp_captured_len());
    TEST_ASSERT_EQUAL_MEMORY(FRAME, tcp_captured(), EMBED_SIZEOF(FRAME));

    (void)rover(CASTER_PORT, "GET /BASE1 HTTP/1.1\r\nHost: h\r\nNtrip-Version: Ntrip/2.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("HTTP/1.1 200 OK\r\n"));
    TEST_ASSERT_TRUE(answered("Content-Type: gnss/data\r\n"));
    TEST_ASSERT_EQUAL_INT(2, protocore_ntrip_caster_broadcast("BASE1", FRAME, EMBED_SIZEOF(FRAME)));
}

// A request can come in more than one segment, and a rover that streams can send its position. The caster ignores the
// position, and the rover stays.
void test_a_request_in_parts_and_the_position_of_a_rover(void)
{
    static const char REST[] = "SE1 HTTP/1.0\r\n\r\n";
    static const char POSITION[] = "$GPGGA,172814.0,3723.46,N,12202.26,W,2,6,1.2,18.893,M,-25.669,M,2.0,0031*4F\r\n";
    const int connection = rover(CASTER_PORT, "GET /BA");
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_subscriber_count("BASE1"));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast("BASE1", (const embed_u8 *)"x", 1u));
    (void)host_peer_send(connection, REST, EMBED_SIZEOF(REST) - 1u);
    pass();
    TEST_ASSERT_TRUE(answered("ICY 200 OK"));
    (void)host_peer_send(connection, POSITION, EMBED_SIZEOF(POSITION) - 1u);
    pass();
    TEST_ASSERT_EQUAL_INT(1, protocore_ntrip_caster_subscriber_count("BASE1"));
    TEST_ASSERT_FALSE(host_peer_fin_seen(connection));
}

// "GET /" asks for the source table. A mount that the listener does not have gets the table too. A listener shows its
// own mounts alone.
void test_the_source_table_of_a_listener(void)
{
    TEST_ASSERT_TRUE(protocore_ntrip_caster_add_mount((embed_u8)(g_listener + 1u), &BASE2, EMBED_NULL));
    int connection = rover(CASTER_PORT, "GET / HTTP/1.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("SOURCETABLE 200 OK\r\n"));
    TEST_ASSERT_TRUE(answered("STR;BASE1;Roof;"));
    TEST_ASSERT_FALSE(answered("BASE2"));
    TEST_ASSERT_TRUE(answered("ENDSOURCETABLE\r\n"));
    TEST_ASSERT_TRUE(host_peer_fin_seen(connection));

    connection = rover(CASTER_PORT, "GET /BASE2 HTTP/1.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("SOURCETABLE 200 OK\r\n"));
    TEST_ASSERT_TRUE(host_peer_fin_seen(connection));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_subscriber_count("BASE2"));
    (void)rover(OTHER_PORT, "GET /BASE2 HTTP/1.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("ICY 200 OK"));
    TEST_ASSERT_EQUAL_INT(1, protocore_ntrip_caster_subscriber_count("BASE2"));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_subscriber_count("BASE1"));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast("BASE1", (const embed_u8 *)"x", 1u));
}

// With no room for the table in the pool, the connection ends with no answer. The next rover gets its table.
void test_a_full_pool_gives_no_table(void)
{
    const MinimumSecurityGuard *const guard = protocore_plain_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 256u, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(taken);
    const int connection = rover(CASTER_PORT, "GET / HTTP/1.0\r\n\r\n");
    guard->buf_release(taken, protocore_plain_owner());
    TEST_ASSERT_EQUAL_UINT(0u, tcp_captured_len());
    TEST_ASSERT_TRUE(host_peer_fin_seen(connection));
    (void)rover(CASTER_PORT, "GET / HTTP/1.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("SOURCETABLE 200 OK\r\n"));
}

// RFC 7617: a mount with credentials needs them. No header, a wrong length and a wrong octet each get a refusal.
void test_a_mount_with_credentials(void)
{
    static const char *const REFUSED[] = {
        "GET /BASE2 HTTP/1.0\r\n\r\n",
        "GET /BASE2 HTTP/1.0\r\nAuthorization: Basic QWxhZGRpbg==\r\n\r\n",
        "GET /BASE2 HTTP/1.0\r\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZR==\r\n\r\n",
    };
    TEST_ASSERT_TRUE(protocore_ntrip_caster_add_mount(g_listener, &BASE2, "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
    for (embed_word at = 0u; at < EMBED_SIZEOF(REFUSED) / EMBED_SIZEOF(REFUSED[0]); at++)
    {
        const int connection = rover(CASTER_PORT, REFUSED[at]);
        TEST_ASSERT_TRUE_MESSAGE(answered("ERROR - Bad Password\r\n"), REFUSED[at]);
        TEST_ASSERT_TRUE(host_peer_fin_seen(connection));
    }
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_subscriber_count("BASE2"));
    (void)rover(CASTER_PORT, "GET /BASE2 HTTP/1.0\r\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n");
    TEST_ASSERT_TRUE(answered("ICY 200 OK"));
}

// Another method, and a head that does not end inside the buffer of the request, each get an error and the end.
void test_a_request_that_is_refused(void)
{
    static char large[PROTOCORE_NTRIP_REQ_MAX + 64u];
    int connection = rover(CASTER_PORT, "POST /BASE1 HTTP/1.1\r\nNtrip-Version: Ntrip/2.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\n"));
    TEST_ASSERT_TRUE(host_peer_fin_seen(connection));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = large, .val = (embed_u8)'a', .bytes = EMBED_SIZEOF(large) - 1u);
    connection = rover(CASTER_PORT, large);
    TEST_ASSERT_TRUE(answered("ERROR - Bad Request\r\n"));
    TEST_ASSERT_TRUE(host_peer_fin_seen(connection));
}

// The table of the rovers has a fixed size. One rover more gets the end of its connection, and a rover that leaves
// makes room for the next one.
void test_the_table_of_the_rovers_is_full(void)
{
    int connections[PROTOCORE_NTRIP_MAX_ROVERS];
    for (int at = 0; at < PROTOCORE_NTRIP_MAX_ROVERS; at++)
    {
        connections[at] = rover(CASTER_PORT, "GET /BASE1 HTTP/1.0\r\n\r\n");
    }
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NTRIP_MAX_ROVERS, protocore_ntrip_caster_subscriber_count("BASE1"));
    // The refused rover sends its request with its connection. The request has no rover, and nothing answers it.
    const int refused = host_peer_connect(CASTER_PORT);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, refused);
    tcp_capture_reset();
    (void)host_peer_send(refused, "GET /BASE1 HTTP/1.0\r\n\r\n", 23u);
    pass();
    pass();
    TEST_ASSERT_FALSE(answered("ICY 200 OK"));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NTRIP_MAX_ROVERS, protocore_ntrip_caster_subscriber_count("BASE1"));
    // A refused connection that ends before it sends is no rover either.
    host_peer_reset(host_peer_connect(CASTER_PORT));
    pass();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NTRIP_MAX_ROVERS, protocore_ntrip_caster_subscriber_count("BASE1"));
    host_peer_close(connections[0]);
    pass();
    host_peer_close(connections[1]);
    pass();
    TEST_ASSERT_EQUAL_INT(PROTOCORE_NTRIP_MAX_ROVERS - 2, protocore_ntrip_caster_subscriber_count("BASE1"));
    (void)rover(CASTER_PORT, "GET /BASE1 HTTP/1.0\r\n\r\n");
    TEST_ASSERT_TRUE(answered("ICY 200 OK"));
}

// A rover whose window has no room loses the message and stays. A rover that cannot get its answer leaves.
void test_a_rover_with_no_room(void)
{
    static embed_u8 frame[1024];
    const int connection = rover(CASTER_PORT, "GET /BASE1 HTTP/1.0\r\n\r\n");
    protocore_pcb *const pcb = host_peer_stack_pcb(connection);
    TEST_ASSERT_TRUE(host_peer_room(pcb, 100u));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast("BASE1", frame, EMBED_SIZEOF(frame)));
    TEST_ASSERT_EQUAL_INT(1, protocore_ntrip_caster_subscriber_count("BASE1"));
    host_peer_hold(host_peer_conn_of(pcb), EMBED_FALSE);

    const int second = host_peer_connect(CASTER_PORT);
    pass();
    TEST_ASSERT_TRUE(host_peer_room(host_peer_stack_pcb(second), 2u));
    (void)host_peer_send(second, "GET /BASE1 HTTP/1.0\r\n\r\n", 23u);
    pass();
    TEST_ASSERT_EQUAL_INT(1, protocore_ntrip_caster_subscriber_count("BASE1"));
}

// A mount needs a name that fits, a place in the table and a record for the source table. A refused one takes nothing.
void test_a_mount_that_is_refused(void)
{
    static char name[PROTOCORE_NTRIP_MOUNT_MAX + 1u];
    static char identifier[200];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = name, .val = (embed_u8)'n', .bytes = EMBED_SIZEOF(name) - 1u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = identifier, .val = (embed_u8)'i', .bytes = EMBED_SIZEOF(identifier) - 1u);
    NtripMount mount = BASE2;
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, EMBED_NULL, EMBED_NULL));
    mount.mountpoint = EMBED_NULL;
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, &mount, EMBED_NULL));
    mount.mountpoint = "";
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, &mount, EMBED_NULL));
    mount.mountpoint = name;
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, &mount, EMBED_NULL));
    mount = BASE2;
    mount.lat_cdeg = 9100;
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, &mount, EMBED_NULL));
    mount = BASE2;
    mount.identifier = identifier;
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, &mount, EMBED_NULL));
    const MinimumSecurityGuard *const guard = protocore_plain_guard();
    void *const taken = guard->temporary_buf_alloc(guard->buf_available() - 128u, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(taken);
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, &BASE2, EMBED_NULL));
    guard->buf_release(taken, protocore_plain_owner());
    for (int at = 1; at < PROTOCORE_NTRIP_MAX_MOUNTS; at++)
    {
        TEST_ASSERT_TRUE(protocore_ntrip_caster_add_mount(g_listener, &BASE2, EMBED_NULL));
    }
    TEST_ASSERT_FALSE(protocore_ntrip_caster_add_mount(g_listener, &BASE2, EMBED_NULL));
}

// Each call with a name that no mount has, or with no message, reaches nobody.
void test_a_broadcast_to_nobody(void)
{
    static const embed_u8 FRAME[1] = {0xD3};
    static char name[PROTOCORE_NTRIP_MOUNT_MAX + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = name, .val = (embed_u8)'n', .bytes = EMBED_SIZEOF(name) - 1u);
    (void)rover(CASTER_PORT, "GET /BASE1 HTTP/1.0\r\n\r\n");
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast(EMBED_NULL, FRAME, 1u));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast("BASE1", EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast("BASE1", FRAME, 0u));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast("BASE1", FRAME, 0x10000u));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast("BASE9", FRAME, 1u));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_broadcast(name, FRAME, 1u));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_subscriber_count(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(0, protocore_ntrip_caster_subscriber_count("BASE9"));
    TEST_ASSERT_EQUAL_INT(1, protocore_ntrip_caster_broadcast("BASE1", FRAME, 1u));
}
