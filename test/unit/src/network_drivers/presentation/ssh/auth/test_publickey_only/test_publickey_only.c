// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// auth/auth.c (RFC 4252) in a build with PROTOCORE_SSH_ALLOW_PASSWORD 0. No password opens a session, and the server
// offers the "publickey" method only.

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "server/clock/clock.h"
#include <Arduino.h> // set_millis(): time past the cooldown of a change
#include <unity.h>

static int s_calls;

// A verifier that accepts each password. The build must never call it.
static embed_bool accept_all_cb(const char *user, const char *password)
{
    (void)user;
    (void)password;
    s_calls++;
    return EMBED_TRUE;
}

static void change_cb(embed_u8 slot, const char *user, const char *old_password, const char *new_password)
{
    (void)slot;
    (void)user;
    (void)old_password;
    (void)new_password;
    s_calls++;
}

void setUp(void)
{
    ssh_transport_init(0);
    ssh_pkt_init(0);
    SshAuthV.slot = 0;
    SshAuth.reset(protocore_ssh_auth_span());
    SshAuthV.cbs.password_cb = accept_all_cb;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    SshAuthV.cbs.password_change_cb = change_cb;
    SshAuth.set_password_change_cb(protocore_ssh_auth_span());
    s_calls = 0;
}

void tearDown(void)
{
    SshAuthV.cbs.password_cb = EMBED_NULL;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
    SshAuthV.cbs.password_change_cb = EMBED_NULL;
    SshAuth.set_password_change_cb(protocore_ssh_auth_span());
}

// The answer of connection 0 to the request @p request must be a FAILURE that names the "publickey" method only.
static void fails_with_publickey_only(const embed_u8 *request, embed_word len)
{
    // byte 51, string "publickey", boolean FALSE (RFC 4252 sec 5.1)
    static const embed_u8 WANT[] = {
        SSH_MSG_USERAUTH_FAILURE, 0, 0, 0, 9, 'p', 'u', 'b', 'l', 'i', 'c', 'k', 'e', 'y', 0};
    embed_u8 out[128];
    SshAuthV.slot = 0;
    SshAuthV.msg.payload = request;
    SshAuthV.msg.len = len;
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = EMBED_SIZEOF(out);
    SshAuth.handle_request(protocore_ssh_auth_span());
    TEST_ASSERT_EQUAL_INT(0, SshAuthV.i32);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), SshAuthV.out_args.out_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));
    PhaseMachineV.auth_complete_args.i = 0;
    PhaseMachine.auth_complete(protocore_ssh_auth_span());
    TEST_ASSERT_FALSE_MESSAGE(PhaseMachineV.ok, "a password opened the session");
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, s_calls, "the build gave a password to the application");
}

// byte 50, string "root", string "ssh-connection", string "password", boolean change, string password (RFC 4252 sec 8).
// A change also has the string of the new password.
#define PASSWORD_HEAD                                                                                                  \
    SSH_MSG_USERAUTH_REQUEST, 0, 0, 0, 4, 'r', 'o', 'o', 't', 0, 0, 0, 14, 's', 's', 'h', '-', 'c', 'o', 'n', 'n',     \
        'e', 'c', 't', 'i', 'o', 'n', 0, 0, 0, 8, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd'

void test_sec8_no_password_opens_a_session(void)
{
    static const embed_u8 REQUEST[] = {PASSWORD_HEAD, 0, 0, 0, 0, 3, 'a', 'n', 'y'};
    fails_with_publickey_only(REQUEST, EMBED_SIZEOF(REQUEST));
}

// The time is past the cooldown of a change. Thus only the build refuses it.
void test_sec8_no_password_change_starts(void)
{
    set_millis(2u * PROTOCORE_SSH_PW_CHANGE_COOLDOWN_MS);
    Clock.millis(Clock.internal);
    static const embed_u8 REQUEST[] = {PASSWORD_HEAD, 1, 0, 0, 0, 3, 'o', 'l', 'd', 0, 0, 0, 3, 'n', 'e', 'w'};
    fails_with_publickey_only(REQUEST, EMBED_SIZEOF(REQUEST));
}
