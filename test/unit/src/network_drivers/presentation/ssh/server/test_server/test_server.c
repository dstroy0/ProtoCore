// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// server/server.c (RFC 4253 sec 4.1, RFC 4254 sec 7.1): the role that listens. It has the handler that the session loop
// installs for an SSH connection, and the sockets of each sec 7.1 binding.
//
// "When used over TCP/IP, the server normally listens for connections on port 22." The connection protocol decides
// which bindings exist. Thus the socket comes from here, and the binding asks for it by port.

#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/server/server.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "server/core/proto_handler/proto_handler.h"

#include <unity.h>

// The protocol handler this server registers, reached through its namespace.
static const ProtoHandler *ssh_handler(void)
{
    SshServer.proto_handler(protocore_ssh_server_span());
    return SshServerV.handler;
}

// The handler of a connection that a forwarded port accepted.
static const ProtoHandler *forward_handler(void)
{
    SshServer.rfwd_proto_handler(protocore_ssh_server_span());
    return SshServerV.handler;
}

// The remote-forward listener table, reached through the server namespace.
static int rfwd_listener_open(embed_u16 bind_port)
{
    SshServerV.bind_port = bind_port;
    SshServer.rfwd_listener_open(protocore_ssh_server_span());
    return SshServerV.i32;
}

static void rfwd_listener_close(int handle)
{
    SshServerV.handle = handle;
    SshServer.rfwd_listener_close(protocore_ssh_server_span());
}

void setUp(void)
{
    ConnPoolV.life.conn_timeout_ms = CONN_TIMEOUT_MS;
    ConnPool.init(protocore_conn_pool_span());
}

// Each listener of a case stops, and the next case has the whole pool.
void tearDown(void)
{
    for (embed_u8 idx = 0u; idx < MAX_LISTENERS; idx++)
    {
        TcpListenerV.idx = idx;
        TcpListener.stop(protocore_tcp_listener_span());
    }
}

// ---------------------------------------------------------------------------
// sec 4.1  the handler the session loop installs
// ---------------------------------------------------------------------------

// The accessor exists so the builtins list can bind this role without this file naming the session
// layer. It has to hand back a handler, or nothing dispatches to SSH at all.
static void test_sec4_1_the_ssh_handler_is_published(void)
{
    const ProtoHandler *h = ssh_handler();
    TEST_ASSERT_NOT_NULL(h);
}

// An accepted connection has to be able to start, carry bytes, and be torn down. Thus the three
// events the session loop raises all have somewhere to go.
static void test_sec4_1_the_handler_covers_accept_data_and_close(void)
{
    const ProtoHandler *h = ssh_handler();
    TEST_ASSERT_NOT_NULL(h->on_accept);
    TEST_ASSERT_NOT_NULL(h->on_data);
    TEST_ASSERT_NOT_NULL(h->on_close);
}

// The role also has work that no inbound byte starts. That is the budget of the sec 9 re-exchange, a password change
// that waits, and the pump of the forwards. Thus it takes the poll of the loop.
static void test_sec4_1_the_handler_takes_the_poll(void)
{
    const ProtoHandler *h = ssh_handler();
    TEST_ASSERT_NOT_NULL(h->on_poll);
}

// The accessor is a view of one instance, not a fresh handler per call.
static void test_sec4_1_the_handler_is_one_instance(void)
{
    TEST_ASSERT_EQUAL_PTR(ssh_handler(), ssh_handler());
}

#if PROTOCORE_ENABLE_SSH_SCP || PROTOCORE_ENABLE_SSH_SFTP
static embed_u8 s_closed_ssh_slot;
static embed_u8 s_closed_count;
static void record_close(embed_u8 slot)
{
    s_closed_ssh_slot = slot;
    s_closed_count++;
}

// The close of a connection ends each file transfer on its SSH index. The index then goes back to the pool. Thus each
// transfer must close its file before a new connection takes the index.
static void test_sec4_1_the_close_tells_each_transfer_its_ssh_index(void)
{
    const ProtoHandler *h = ssh_handler();
#if PROTOCORE_ENABLE_SSH_SCP
    SshConnectionV.scp_close_cb = record_close;
    SshConnection.set_scp_close_cb(protocore_ssh_connection_span());
#endif
#if PROTOCORE_ENABLE_SSH_SFTP
    SshConnectionV.sftp_close_cb = record_close;
    SshConnection.set_sftp_close_cb(protocore_ssh_connection_span());
#endif
    s_closed_ssh_slot = 0xFFu;
    s_closed_count = 0u;
    conn_pool[0].proto_slot = (embed_u8)(MAX_SSH_CONNS - 1);

    h->on_close(0);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)(MAX_SSH_CONNS - 1), s_closed_ssh_slot);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)(PROTOCORE_ENABLE_SSH_SCP + PROTOCORE_ENABLE_SSH_SFTP), s_closed_count);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PROTO_SLOT_NONE, conn_pool[0].proto_slot);

    // The connection has no SSH index now. Thus a second close tells no transfer.
    h->on_close(0);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)(PROTOCORE_ENABLE_SSH_SCP + PROTOCORE_ENABLE_SSH_SFTP), s_closed_count);

#if PROTOCORE_ENABLE_SSH_SCP
    SshConnectionV.scp_close_cb = EMBED_NULL;
    SshConnection.set_scp_close_cb(protocore_ssh_connection_span());
#endif
#if PROTOCORE_ENABLE_SSH_SFTP
    SshConnectionV.sftp_close_cb = EMBED_NULL;
    SshConnection.set_sftp_close_cb(protocore_ssh_connection_span());
#endif
    // An application that serves no files sets no callback, and the close still gives the index back.
    conn_pool[0].proto_slot = 0u;
    h->on_close(0);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_PROTO_SLOT_NONE, conn_pool[0].proto_slot);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)(PROTOCORE_ENABLE_SSH_SCP + PROTOCORE_ENABLE_SSH_SFTP), s_closed_count);
}
#endif

#if PROTOCORE_SSH_PORT_FORWARD
// ---------------------------------------------------------------------------
// RFC 4254 sec 7.2  sockets accepted on a forwarded port
// ---------------------------------------------------------------------------

// A connection that comes to a bound port is not an SSH connection. The forward carries it. Thus it gets its own
// handler, and not the one above.
static void test_sec7_2_the_forward_handler_is_published_and_distinct(void)
{
    const ProtoHandler *rf = forward_handler();
    TEST_ASSERT_NOT_NULL(rf);
    TEST_ASSERT_TRUE(rf != ssh_handler());
}

static void test_sec7_2_the_forward_handler_covers_its_events(void)
{
    const ProtoHandler *rf = forward_handler();
    TEST_ASSERT_NOT_NULL(rf->on_accept);
    TEST_ASSERT_NOT_NULL(rf->on_data);
    TEST_ASSERT_NOT_NULL(rf->on_close);
    TEST_ASSERT_NOT_NULL(rf->on_poll);
}

static void test_sec7_2_the_forward_handler_is_one_instance(void)
{
    TEST_ASSERT_EQUAL_PTR(forward_handler(), forward_handler());
}

// ---------------------------------------------------------------------------
// RFC 4254 sec 7.1  the socket a binding accepts on
// ---------------------------------------------------------------------------

// "The 'address to bind' and 'port number to bind' specify the IP address... and port on which
// connections for forwarding are to be accepted." The caller names a port and gets a handle back.
static void test_sec7_1_a_binding_gets_a_listener(void)
{
    const int h = rfwd_listener_open(48080);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, h);
    rfwd_listener_close(h);
}

// Closing gives the listener back. Thus the next binding can have one.
static void test_sec7_1_closing_returns_the_listener(void)
{
    const int a = rfwd_listener_open(48081);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, a);
    rfwd_listener_close(a);

    const int b = rfwd_listener_open(48082);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, b);
    rfwd_listener_close(b);
}

// Two bindings at once are two different sockets. If not, one accepts the connections of the other.
static void test_sec7_1_two_bindings_get_two_listeners(void)
{
    const int a = rfwd_listener_open(48083);
    const int b = rfwd_listener_open(48084);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, a);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, b);
    TEST_ASSERT_NOT_EQUAL_INT(a, b);
    rfwd_listener_close(b);
    rfwd_listener_close(a);
}

// Each listener of the pool is in use. The binding then gets none, and the ones in use stay.
static void test_sec7_1_a_full_pool_gives_no_listener(void)
{
    for (int taken = 0; taken < MAX_LISTENERS; taken++)
    {
        // Explicit cast narrows a port that the bound of the pool keeps in 16 bits
        TEST_ASSERT_EQUAL_INT(taken, rfwd_listener_open((embed_u16)(48090 + taken)));
    }
    TEST_ASSERT_EQUAL_INT(-1, rfwd_listener_open(48099));
    for (int taken = 0; taken < MAX_LISTENERS; taken++)
    {
        TEST_ASSERT_TRUE(listener_pool[taken].active);
    }
}

// Another listener has the port. The binding fails, and takes no entry of the pool.
static void test_sec7_1_a_port_in_use_gives_no_listener(void)
{
    const int first = rfwd_listener_open(48086);
    TEST_ASSERT_EQUAL_INT(0, first);
    TEST_ASSERT_EQUAL_INT(-1, rfwd_listener_open(48086));
    TEST_ASSERT_FALSE(listener_pool[1].active);
}

// After a restart of the server, an old handle can name a listener of the application. That one stays open.
static void test_sec7_1_an_old_handle_stops_no_listener_of_the_application(void)
{
    TcpListenerV.idx = 0;
    TcpListenerV.bind.port = 48087;
    TcpListenerV.bind.proto = PROTO_HTTP;
    TcpListenerV.bind.tls = EMBED_FALSE;
    TcpListener.add(protocore_tcp_listener_span());
    TEST_ASSERT_TRUE(listener_pool[0].active);
    rfwd_listener_close(0);
    TEST_ASSERT_TRUE(listener_pool[0].active);
}

// A handle outside the pool closes nothing.
static void test_sec7_1_closing_a_bad_handle_is_inert(void)
{
    rfwd_listener_close(-1);
    rfwd_listener_close(0x7FFFFFFF);

    const int h = rfwd_listener_open(48085);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, h);
    rfwd_listener_close(h - 1000); // not this one
    rfwd_listener_close(h);
}
#else

// The build has no port forward. A binding gets no listener, a close does nothing, and no handler exists.
static void test_sec7_1_a_build_with_no_forward_gives_no_listener(void)
{
    TEST_ASSERT_EQUAL_INT(-1, rfwd_listener_open(48080));
    rfwd_listener_close(0);
    TEST_ASSERT_NOT_NULL(ssh_handler());
    TEST_ASSERT_NULL(forward_handler());
}
#endif // PROTOCORE_SSH_PORT_FORWARD

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sec4_1_the_ssh_handler_is_published);
    RUN_TEST(test_sec4_1_the_handler_covers_accept_data_and_close);
    RUN_TEST(test_sec4_1_the_handler_takes_the_poll);
    RUN_TEST(test_sec4_1_the_handler_is_one_instance);
#if PROTOCORE_ENABLE_SSH_SCP || PROTOCORE_ENABLE_SSH_SFTP
    RUN_TEST(test_sec4_1_the_close_tells_each_transfer_its_ssh_index);
#endif
#if PROTOCORE_SSH_PORT_FORWARD
    RUN_TEST(test_sec7_2_the_forward_handler_is_published_and_distinct);
    RUN_TEST(test_sec7_2_the_forward_handler_covers_its_events);
    RUN_TEST(test_sec7_2_the_forward_handler_is_one_instance);
    RUN_TEST(test_sec7_1_a_binding_gets_a_listener);
    RUN_TEST(test_sec7_1_closing_returns_the_listener);
    RUN_TEST(test_sec7_1_two_bindings_get_two_listeners);
    RUN_TEST(test_sec7_1_closing_a_bad_handle_is_inert);
    RUN_TEST(test_sec7_1_a_full_pool_gives_no_listener);
    RUN_TEST(test_sec7_1_a_port_in_use_gives_no_listener);
    RUN_TEST(test_sec7_1_an_old_handle_stops_no_listener_of_the_application);
#else
    RUN_TEST(test_sec7_1_a_build_with_no_forward_gives_no_listener);
#endif
    return UNITY_END();
}
