// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// server/server.c (RFC 4253 sec 4.1, RFC 4254 sec 7.1): the listening role - the handler the
// session loop installs for an accepted SSH connection, and the sockets a sec 7.1 binding accepts
// on.
//
// "When used over TCP/IP, the server normally listens for connections on port 22." Listening is
// this role's. Which bindings exist is the connection protocol's decision. Thus the socket comes from
// here and the binding asks for it by port.

#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/server/server.h"
#include "network_drivers/transport/tcp/common/common.h"
#include "server/core/proto_handler/proto_handler.h"
#include <stdint.h>

#include <unity.h>

// The protocol handler this server registers, reached through its namespace.
static const ProtoHandler *ssh_handler(void)
{
    SshServer.proto_handler(protocore_ssh_server_span());
    return SshServerV.handler;
}

// The remote-forward listener table, reached through the server namespace.
static int rfwd_listener_open(uint16_t bind_port)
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
}
void tearDown(void)
{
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

// The role also runs work that no inbound byte triggers - the sec 9 re-exchange budget, a deferred
// password change, the forward pump - so it takes the poll the loop offers.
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
static uint8_t s_closed_ssh_slot;
static uint8_t s_closed_count;
static void record_close(uint8_t slot)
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
    conn_pool[0].proto_slot = (uint8_t)(MAX_SSH_CONNS - 1);

    h->on_close(0);
    TEST_ASSERT_EQUAL_UINT8((uint8_t)(MAX_SSH_CONNS - 1), s_closed_ssh_slot);
    TEST_ASSERT_EQUAL_UINT8((uint8_t)(PROTOCORE_ENABLE_SSH_SCP + PROTOCORE_ENABLE_SSH_SFTP), s_closed_count);

#if PROTOCORE_ENABLE_SSH_SCP
    SshConnectionV.scp_close_cb = NULL;
    SshConnection.set_scp_close_cb(protocore_ssh_connection_span());
#endif
#if PROTOCORE_ENABLE_SSH_SFTP
    SshConnectionV.sftp_close_cb = NULL;
    SshConnection.set_sftp_close_cb(protocore_ssh_connection_span());
#endif
}
#endif

#if PROTOCORE_SSH_PORT_FORWARD
// ---------------------------------------------------------------------------
// RFC 4254 sec 7.2  sockets accepted on a forwarded port
// ---------------------------------------------------------------------------

// A connection arriving on a bound port is not an SSH connection - it is the thing being forwarded -
// so it gets its own handler and not the one above.
static void test_sec7_2_the_forward_handler_is_published_and_distinct(void)
{
    const ProtoHandler *rf = ssh_protocore_rfwd_handler();
    TEST_ASSERT_NOT_NULL(rf);
    TEST_ASSERT_TRUE(rf != ssh_handler());
}

static void test_sec7_2_the_forward_handler_covers_its_events(void)
{
    const ProtoHandler *rf = ssh_protocore_rfwd_handler();
    TEST_ASSERT_NOT_NULL(rf->on_accept);
    TEST_ASSERT_NOT_NULL(rf->on_data);
    TEST_ASSERT_NOT_NULL(rf->on_close);
    TEST_ASSERT_NOT_NULL(rf->on_poll);
}

static void test_sec7_2_the_forward_handler_is_one_instance(void)
{
    TEST_ASSERT_EQUAL_PTR(ssh_protocore_rfwd_handler(), ssh_protocore_rfwd_handler());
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

// Two bindings at once are two different sockets, or one would accept the other's connections.
static void test_sec7_1_two_bindings_get_two_listeners(void)
{
    const int a = rfwd_listener_open(48083);
    const int b = rfwd_listener_open(48084);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, a);
    if (b >= 0)
    {
        TEST_ASSERT_TRUE(a != b);
        rfwd_listener_close(b);
    }
    rfwd_listener_close(a);
}

// A handle that was never opened, or one outside the pool, closes nothing and not stopping
// somebody else's listener.
static void test_sec7_1_closing_a_bad_handle_is_inert(void)
{
    rfwd_listener_close(-1);
    rfwd_listener_close(0x7FFFFFFF);

    const int h = rfwd_listener_open(48085);
    TEST_ASSERT_GREATER_OR_EQUAL_INT(0, h);
    rfwd_listener_close(h - 1000); // not this one
    rfwd_listener_close(h);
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
#endif
    return UNITY_END();
}
