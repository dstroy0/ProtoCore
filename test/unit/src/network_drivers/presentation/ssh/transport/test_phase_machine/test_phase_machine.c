// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The file transport/phase_machine.c: the order of the RFC 4253 messages. It is the only location that decides what a
// connection accepts next. Sec 4.2 identification, sec 7.1 negotiation, sec 8 exchange, sec 7.3 NEWKEYS, and sec 10
// service request. Then RFC 4252 authentication, and sec 9 re-exchange, which runs the same sequence again, and does
// not change the layers above it.

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"

#include <unity.h>

static embed_u8 phase_machine_work[16]; // the borrow an entry takes; PhaseMachine never reads it

void setUp(void)
{
    ssh_transport_init(0);
    ssh_pkt_init(0);
    PhaseMachineV.reset_args.i = 0;
    PhaseMachine.reset(phase_machine_work);
}
void tearDown(void)
{
}

// An exchange runs from the open of the connection, and stops when NEWKEYS crosses.
static void newkeys_crossed(void)
{
    PhaseMachineV.newkeys_done_args.i = 0;
    PhaseMachine.newkeys_done(phase_machine_work);
}

// Drive a connection to the point where authentication completed. There, sec 9 says that a re-exchange must not change
// the connection.
static void run_to_open(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    newkeys_crossed();
    PhaseMachineV.service_done_args.i = 0;
    PhaseMachine.service_done(phase_machine_work);
    PhaseMachineV.auth_done_args.i = 0;
    PhaseMachine.auth_done(phase_machine_work);
}

// ---------------------------------------------------------------------------
// the sequence, in the order the sections come
// ---------------------------------------------------------------------------

// Sec 4.2: the two sides exchange the identification string "before" all other data. Thus a fresh connection waits only
// for it.
void test_sec4_2_a_reset_slot_awaits_the_identification_string(void)
{
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_IDENT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_ident_args.i = 0;
    PhaseMachine.admits_ident(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexinit_args.i = 0;
    PhaseMachine.admits_kexinit(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexdh_init_args.i = 0;
    PhaseMachine.admits_kexdh_init(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_newkeys_args.i = 0;
    PhaseMachine.admits_newkeys(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_service_request_args.i = 0;
    PhaseMachine.admits_service_request(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_userauth_args.i = 0;
    PhaseMachine.admits_userauth(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

// Sec 7.1: key exchange begins when each side sends SSH_MSG_KEXINIT. A whole identification string permits that step.
void test_sec7_1_identification_opens_negotiation(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_KEXINIT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexinit_args.i = 0;
    PhaseMachine.admits_kexinit(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexdh_init_args.i = 0;
    PhaseMachine.admits_kexdh_init(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

// Sec 8: the own messages of the exchange follow negotiation, and do not come before it.
void test_sec8_negotiation_opens_the_exchange(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_DH_INIT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexdh_init_args.i = 0;
    PhaseMachine.admits_kexdh_init(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexinit_args.i = 0;
    PhaseMachine.admits_kexinit(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok); // an exchange is already running (sec 9)
}

// Sec 7.3: key exchange ends when each side sends an SSH_MSG_NEWKEYS message.
void test_sec7_3_the_exchange_ends_at_newkeys(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_NEWKEYS;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_newkeys_args.i = 0;
    PhaseMachine.admits_newkeys(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_service_request_args.i = 0;
    PhaseMachine.admits_service_request(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok); // not until NEWKEYS crosses
}

// Sec 10: the client sends a service request when a secure transport layer connection exists. Thus the machine accepts
// it after NEWKEYS, and not before.
void test_sec10_newkeys_opens_the_service_request(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    PhaseMachineV.newkeys_done_args.i = 0;
    PhaseMachine.newkeys_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_SERVICE;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_service_request_args.i = 0;
    PhaseMachine.admits_service_request(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_userauth_args.i = 0;
    PhaseMachine.admits_userauth(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

// RFC 4252 sec 11: the authentication protocol "runs over a secure transport layer protocol", once its service started.
void test_rfc4252_service_opens_authentication(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    PhaseMachineV.newkeys_done_args.i = 0;
    PhaseMachine.newkeys_done(phase_machine_work);
    PhaseMachineV.service_done_args.i = 0;
    PhaseMachine.service_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_AUTH;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_userauth_args.i = 0;
    PhaseMachine.admits_userauth(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.auth_complete_args.i = 0;
    PhaseMachine.auth_complete(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.is_open_args.i = 0;
    PhaseMachine.is_open(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

// RFC 4254 runs over the authentication protocol. Thus the connection protocol opens only after it.
void test_rfc4254_authentication_opens_the_connection_protocol(void)
{
    run_to_open();
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_OPEN;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.is_open_args.i = 0;
    PhaseMachine.is_open(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.auth_complete_args.i = 0;
    PhaseMachine.auth_complete(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// ---------------------------------------------------------------------------
// sec 9  Key Re-Exchange
// ---------------------------------------------------------------------------

// A side starts key re-exchange when it sends an SSH_MSG_KEXINIT packet, if no key exchange is in progress. An open
// connection has none in progress. Thus one can start.
void test_sec9_an_open_connection_admits_a_re_exchange(void)
{
    run_to_open();
    PhaseMachineV.admits_rekey_args.i = 0;
    PhaseMachine.admits_rekey(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexinit_args.i = 0;
    PhaseMachine.admits_kexinit(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// RFC 4253 sec 9: an exchange starts "when not already doing a key exchange". One runs from KEXINIT through
// NEWKEYS, and a second cannot start inside it.
void test_sec9_no_second_exchange_while_one_runs(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.admits_rekey_args.i = 0;
    PhaseMachine.admits_rekey(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok); // DH_INIT: mid-exchange
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    PhaseMachineV.admits_rekey_args.i = 0;
    PhaseMachine.admits_rekey(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok); // NEWKEYS: still mid-exchange
}

// Nor before the identification string, when no exchange can run at all.
void test_sec9_no_re_exchange_before_identification(void)
{
    PhaseMachineV.admits_rekey_args.i = 0;
    PhaseMachine.admits_rekey(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexinit_args.i = 0;
    PhaseMachine.admits_kexinit(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

// The machine processes a re-exchange the same as the initial key exchange, and runs the same sequence.
void test_sec9_re_exchange_runs_the_same_sequence(void)
{
    run_to_open();
    PhaseMachineV.rekey_begin_args.i = 0;
    PhaseMachine.rekey_begin(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_KEXINIT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_DH_INIT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_NEWKEYS;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// Key exchange does not affect the protocols above the SSH transport layer. A re-exchange from OPEN ends back at OPEN,
// and not at the service request.
void test_sec9_re_exchange_from_open_returns_to_open(void)
{
    run_to_open();
    PhaseMachineV.rekey_begin_args.i = 0;
    PhaseMachine.rekey_begin(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    newkeys_crossed();
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_OPEN;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.is_open_args.i = 0;
    PhaseMachine.is_open(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// The same rule in the middle of authentication. A re-exchange that starts while a userauth request is in flight puts
// the connection back into authentication. It does not go back to the service request that it already answered.
void test_sec9_re_exchange_mid_authentication_returns_to_authentication(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    newkeys_crossed();
    PhaseMachineV.service_done_args.i = 0;
    PhaseMachine.service_done(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_AUTH;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);

    PhaseMachineV.rekey_begin_args.i = 0;
    PhaseMachine.rekey_begin(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    newkeys_crossed();
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_AUTH;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_userauth_args.i = 0;
    PhaseMachine.admits_userauth(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// And from the service phase, which the first exchange reaches.
void test_sec9_re_exchange_from_service_returns_to_service(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    newkeys_crossed();
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_SERVICE;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);

    PhaseMachineV.rekey_begin_args.i = 0;
    PhaseMachine.rekey_begin(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    newkeys_crossed();
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_SERVICE;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// A re-exchange does not undo authentication: the connection stays authenticated across it.
void test_sec9_authentication_survives_a_re_exchange(void)
{
    run_to_open();
    PhaseMachineV.rekey_begin_args.i = 0;
    PhaseMachine.rekey_begin(phase_machine_work);
    PhaseMachineV.auth_complete_args.i = 0;
    PhaseMachine.auth_complete(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok); // still authenticated mid-exchange
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    PhaseMachineV.newkeys_done_args.i = 0;
    PhaseMachine.newkeys_done(phase_machine_work);
    PhaseMachineV.auth_complete_args.i = 0;
    PhaseMachine.auth_complete(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// ---------------------------------------------------------------------------
// sec 7.1  the answer to a KEXINIT
// ---------------------------------------------------------------------------
// "a party MUST respond with its own SSH_MSG_KEXINIT message, except when the received
// SSH_MSG_KEXINIT already was a reply."

void test_sec7_1_a_first_kexinit_is_answered(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_needs_reply_args.i = 0;
    PhaseMachine.kexinit_needs_reply(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok); // this end has not sent one yet
}

void test_sec7_1_a_kexinit_that_was_a_reply_is_not_answered(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_out_args.i = 0; // ours is already out. Thus the peer's is the reply
    PhaseMachine.kexinit_out(phase_machine_work);
    PhaseMachineV.kexinit_needs_reply_args.i = 0;
    PhaseMachine.kexinit_needs_reply(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

static embed_bool window_is_open(embed_u8 i)
{
    PhaseMachineV.window_open_args.i = i;
    PhaseMachine.window_open(phase_machine_work);
    return PhaseMachineV.ok;
}

static embed_bool rekey_is_waiting(embed_u8 i)
{
    PhaseMachineV.rekey_waits_args.i = i;
    PhaseMachine.rekey_waits(phase_machine_work);
    return PhaseMachineV.ok;
}

// RFC 4253 sec 7.1: the limits on what a party sends run from its KEXINIT to its NEWKEYS. The KEXINIT of the peer does
// not open that window, and a reset closes it.
void test_sec7_1_the_window_runs_from_our_kexinit_to_our_newkeys(void)
{
    run_to_open();
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    TEST_ASSERT_FALSE(window_is_open(0));
    PhaseMachineV.kexinit_out_args.i = 0;
    PhaseMachine.kexinit_out(phase_machine_work);
    TEST_ASSERT_TRUE(window_is_open(0));
    PhaseMachineV.newkeys_out_args.i = 0;
    PhaseMachine.newkeys_out(phase_machine_work);
    TEST_ASSERT_FALSE(window_is_open(0));
    PhaseMachine.kexinit_out(phase_machine_work);
    PhaseMachineV.reset_args.i = 0;
    PhaseMachine.reset(phase_machine_work);
    TEST_ASSERT_FALSE(window_is_open(0));
}

// RFC 4253 sec 9: a re-exchange that is due waits until it runs. The NEWKEYS of that exchange ends the wait.
void test_sec9_a_due_re_exchange_waits_until_its_newkeys(void)
{
    run_to_open();
    TEST_ASSERT_FALSE(rekey_is_waiting(0));
    PhaseMachineV.rekey_wait_args.i = 0;
    PhaseMachine.rekey_wait(phase_machine_work);
    TEST_ASSERT_TRUE(rekey_is_waiting(0));
    PhaseMachineV.rekey_begin_args.i = 0;
    PhaseMachine.rekey_begin(phase_machine_work);
    TEST_ASSERT_TRUE(rekey_is_waiting(0));
    newkeys_crossed();
    TEST_ASSERT_FALSE(rekey_is_waiting(0));
}

// An entry that is not in the pool has no window and no re-exchange, and a write to it changes nothing.
void test_the_window_of_an_entry_outside_the_pool_stays_closed(void)
{
    PhaseMachineV.kexinit_out_args.i = MAX_SSH_CONNS;
    PhaseMachine.kexinit_out(phase_machine_work);
    PhaseMachineV.rekey_wait_args.i = MAX_SSH_CONNS;
    PhaseMachine.rekey_wait(phase_machine_work);
    TEST_ASSERT_FALSE(window_is_open(MAX_SSH_CONNS));
    TEST_ASSERT_FALSE(rekey_is_waiting(MAX_SSH_CONNS));
    TEST_ASSERT_FALSE(window_is_open(0));
    TEST_ASSERT_FALSE(rekey_is_waiting(0));
}

// ---------------------------------------------------------------------------
// reset, and the pool's edge
// ---------------------------------------------------------------------------

// Sec 4.2 again: a reset puts the sequence back at the identification string. It moves only the phase. The session
// holds the authentication state of the connection, and the transport zeroes the session when it gives the connection
// out. This machine does not hold it.
void test_reset_returns_to_the_identification_string(void)
{
    run_to_open();
    PhaseMachineV.reset_args.i = 0;
    PhaseMachine.reset(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_IDENT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.is_open_args.i = 0;
    PhaseMachine.is_open(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_ident_args.i = 0;
    PhaseMachine.admits_ident(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.admits_userauth_args.i = 0;
    PhaseMachine.admits_userauth(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

// A reset also drops the phase that a re-exchange returns to. The first exchange on a fresh connection ends at the sec
// 10 service request. It does not end at a phase that the previous connection got to.
void test_reset_resumes_a_first_exchange_at_the_service_request(void)
{
    run_to_open();
    PhaseMachineV.reset_args.i = 0;
    PhaseMachine.reset(phase_machine_work);
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(phase_machine_work);
    newkeys_crossed();
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_SERVICE;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// Every query answers false for a connection index outside the pool, and does not read past the pool.
void test_slot_past_the_pool_admits_nothing(void)
{
    const embed_u8 bad = MAX_SSH_CONNS;
    PhaseMachineV.admits_ident_args.i = bad;
    PhaseMachine.admits_ident(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexinit_args.i = bad;
    PhaseMachine.admits_kexinit(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_kexdh_init_args.i = bad;
    PhaseMachine.admits_kexdh_init(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_newkeys_args.i = bad;
    PhaseMachine.admits_newkeys(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_service_request_args.i = bad;
    PhaseMachine.admits_service_request(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_userauth_args.i = bad;
    PhaseMachine.admits_userauth(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.admits_rekey_args.i = bad;
    PhaseMachine.admits_rekey(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.auth_complete_args.i = bad;
    PhaseMachine.auth_complete(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.is_open_args.i = bad;
    PhaseMachine.is_open(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.kexinit_needs_reply_args.i = bad;
    PhaseMachine.kexinit_needs_reply(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
    PhaseMachineV.is_args.i = bad;
    PhaseMachineV.is_args.p = SSH_PHASE_IDENT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_FALSE(PhaseMachineV.ok);
}

// An advance of a connection index outside the pool touches nothing inside it.
void test_advancing_a_bad_slot_is_inert(void)
{
    run_to_open();
    const embed_u8 bad = MAX_SSH_CONNS;
    PhaseMachineV.reset_args.i = bad;
    PhaseMachine.reset(phase_machine_work);
    PhaseMachineV.ident_done_args.i = bad;
    PhaseMachine.ident_done(phase_machine_work);
    PhaseMachineV.kexinit_done_args.i = bad;
    PhaseMachine.kexinit_done(phase_machine_work);
    PhaseMachineV.kex_done_args.i = bad;
    PhaseMachine.kex_done(phase_machine_work);
    PhaseMachineV.newkeys_done_args.i = bad;
    PhaseMachine.newkeys_done(phase_machine_work);
    PhaseMachineV.service_done_args.i = bad;
    PhaseMachine.service_done(phase_machine_work);
    PhaseMachineV.auth_done_args.i = bad;
    PhaseMachine.auth_done(phase_machine_work);
    PhaseMachineV.rekey_begin_args.i = bad;
    PhaseMachine.rekey_begin(phase_machine_work);
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_OPEN;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}

// Each connection keeps its own phase. Thus the progress of one connection is not the progress of another.
void test_phases_are_per_slot(void)
{
    if (MAX_SSH_CONNS < 2)
    {
        TEST_IGNORE_MESSAGE("needs a second slot");
        return;
    }
    PhaseMachineV.reset_args.i = 1;
    PhaseMachine.reset(phase_machine_work);
    run_to_open();
    PhaseMachineV.is_args.i = 0;
    PhaseMachineV.is_args.p = SSH_PHASE_OPEN;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
    PhaseMachineV.is_args.i = 1;
    PhaseMachineV.is_args.p = SSH_PHASE_IDENT;
    PhaseMachine.is(phase_machine_work);
    TEST_ASSERT_TRUE(PhaseMachineV.ok);
}
