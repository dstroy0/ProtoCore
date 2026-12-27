// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file phase_machine.c
 * @brief The handshake phase machine, RFC 4253 sec 4.2 through sec 10.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_phase_machine_get(const embed_u8 *work);
void protocore_phase_machine_is(const embed_u8 *work);

void protocore_phase_machine_get(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.get_args.i;

    PhaseMachineV.value = (i < MAX_SSH_CONNS) ? ssh_sess[i].phase : SSH_PHASE_IDENT;
}

void protocore_phase_machine_is(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.is_args.i;
    SshPhase p = PhaseMachineV.is_args.p;

    PhaseMachineV.ok = i < MAX_SSH_CONNS && ssh_sess[i].phase == p;
}

// The one writer. Every advance below goes through it. Thus a phase change is a single site to read.
static void phase_set(embed_u8 i, SshPhase p)
{
    if (i < MAX_SSH_CONNS)
    {
        ssh_sess[i].phase = p;
    }
}

// ---------------------------------------------------------------------------
// Advances
// ---------------------------------------------------------------------------

// A re-exchange interrupts an established connection and must give it back with no change (sec 9).
// Only the phases that live past an exchange need a record. During the first exchange the phase is
// part of the handshake, and the connection resumes at the sec 10 service request.
static void remember_phase(embed_u8 i)
{
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    const SshPhase p = ssh_sess[i].phase;
    if (p == SSH_PHASE_SERVICE || p == SSH_PHASE_AUTH || p == SSH_PHASE_OPEN)
    {
        ssh_sess[i].phase_before_kex = p;
    }
}

void protocore_phase_machine_reset(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.reset_args.i;

    if (i < MAX_SSH_CONNS)
    {
        // Nothing to resume yet: the first exchange ends at the sec 10 service request. That exchange runs from the
        // time that the connection opens.
        ssh_sess[i].phase_before_kex = SSH_PHASE_SERVICE;
        ssh_sess[i].kex_active = EMBED_TRUE;
        ssh_sess[i].kexinit_sent = EMBED_FALSE;
        ssh_sess[i].rekey_waits = EMBED_FALSE;
    }
    phase_set(i, SSH_PHASE_IDENT);
}

void protocore_phase_machine_ident_done(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.ident_done_args.i;

    phase_set(i, SSH_PHASE_KEXINIT);
}

// Start an exchange. The connection stands in the phase that the exchange interrupts, and it waits in @p next.
static void exchange_begin(embed_u8 i, SshPhase next)
{
    remember_phase(i);
    if (i < MAX_SSH_CONNS)
    {
        ssh_sess[i].kex_active = EMBED_TRUE;
    }
    phase_set(i, next);
}

// An established connection comes here when the peer opens the re-exchange. Thus this is the other
// place where the current phase can be one that the connection resumes.
void protocore_phase_machine_kexinit_done(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.kexinit_done_args.i;

    exchange_begin(i, SSH_PHASE_DH_INIT);
}

void protocore_phase_machine_kex_done(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.kex_done_args.i;

    phase_set(i, SSH_PHASE_NEWKEYS);
}

// RFC 4253 sec 9: "key exchange does not affect the protocols that lie above the SSH transport layer". The connection
// resumes where the exchange interrupted it. For the first exchange, that is the sec 10 service
// request. For a re-exchange, it is the phase that ran before, an RFC 4252 authentication too.
void protocore_phase_machine_newkeys_done(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.newkeys_done_args.i;

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    ssh_sess[i].kex_active = EMBED_FALSE;
    ssh_sess[i].rekey_waits = EMBED_FALSE;
    phase_set(i, ssh_sess[i].phase_before_kex);
}

void protocore_phase_machine_service_done(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.service_done_args.i;

    phase_set(i, SSH_PHASE_AUTH);
}

// A successful authentication is one event. The connection has its authentication, and the channel
// protocol can start. Thus this function records both, and the call sites do not.
void protocore_phase_machine_auth_done(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.auth_done_args.i;

    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    ssh_sess[i].authed = EMBED_TRUE;
    phase_set(i, SSH_PHASE_OPEN);
}

// This end opens the re-exchange. Thus the phase it interrupts is still current here.
void protocore_phase_machine_rekey_begin(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.rekey_begin_args.i;

    exchange_begin(i, SSH_PHASE_KEXINIT);
}

// RFC 4253 sec 7.1 limits what a party sends from its KEXINIT to its NEWKEYS. That window is narrower than the
// exchange. An exchange already runs while this end did not send its KEXINIT yet, and that KEXINIT must go out.
static void window_set(embed_u8 i, embed_bool open)
{
    if (i < MAX_SSH_CONNS)
    {
        ssh_sess[i].kexinit_sent = open;
    }
}

void protocore_phase_machine_kexinit_out(const embed_u8 *work)
{
    (void)work;
    window_set(PhaseMachineV.kexinit_out_args.i, EMBED_TRUE);
}

void protocore_phase_machine_newkeys_out(const embed_u8 *work)
{
    (void)work;
    window_set(PhaseMachineV.newkeys_out_args.i, EMBED_FALSE);
}

void protocore_phase_machine_window_open(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = PhaseMachineV.window_open_args.i;

    PhaseMachineV.ok = i < MAX_SSH_CONNS && ssh_sess[i].kexinit_sent;
}

void protocore_phase_machine_rekey_wait(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = PhaseMachineV.rekey_wait_args.i;

    if (i < MAX_SSH_CONNS)
    {
        ssh_sess[i].rekey_waits = EMBED_TRUE;
    }
}

void protocore_phase_machine_rekey_waits(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = PhaseMachineV.rekey_waits_args.i;

    PhaseMachineV.ok = i < MAX_SSH_CONNS && ssh_sess[i].rekey_waits;
}

// ---------------------------------------------------------------------------
// Admissibility
// ---------------------------------------------------------------------------

void protocore_phase_machine_admits_ident(const embed_u8 *work)
{
    embed_u8 i = PhaseMachineV.admits_ident_args.i;

    PhaseMachineV.is_args.i = i;
    PhaseMachineV.is_args.p = SSH_PHASE_IDENT;
    protocore_phase_machine_is(work);
}

// An exchange runs from the KEXINIT that starts it to the NEWKEYS that ends it. No exchange can run
// before the identification strings.
//
// RFC 4253 sec 7.1: "a party MUST respond with its own SSH_MSG_KEXINIT message, except when the
// received SSH_MSG_KEXINIT already was a reply." The KEXINIT is a reply only when this end sent its own first. The
// window records that. The phase alone cannot tell the two cases apart.
void protocore_phase_machine_admits_kexinit(const embed_u8 *work)
{
    embed_u8 i = PhaseMachineV.admits_kexinit_args.i;

    PhaseMachineV.get_args.i = i;
    protocore_phase_machine_get(work);
    const SshPhase p = PhaseMachineV.value;
    PhaseMachineV.ok = p != SSH_PHASE_IDENT && p != SSH_PHASE_DH_INIT && p != SSH_PHASE_NEWKEYS;
}

void protocore_phase_machine_kexinit_needs_reply(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.kexinit_needs_reply_args.i;

    PhaseMachineV.ok = i < MAX_SSH_CONNS && !ssh_sess[i].kexinit_sent;
}

void protocore_phase_machine_admits_kexdh_init(const embed_u8 *work)
{
    embed_u8 i = PhaseMachineV.admits_kexdh_init_args.i;

    PhaseMachineV.is_args.i = i;
    PhaseMachineV.is_args.p = SSH_PHASE_DH_INIT;
    protocore_phase_machine_is(work);
}

void protocore_phase_machine_admits_newkeys(const embed_u8 *work)
{
    embed_u8 i = PhaseMachineV.admits_newkeys_args.i;

    PhaseMachineV.is_args.i = i;
    PhaseMachineV.is_args.p = SSH_PHASE_NEWKEYS;
    protocore_phase_machine_is(work);
}

void protocore_phase_machine_admits_service_request(const embed_u8 *work)
{
    embed_u8 i = PhaseMachineV.admits_service_request_args.i;

    PhaseMachineV.is_args.i = i;
    PhaseMachineV.is_args.p = SSH_PHASE_SERVICE;
    protocore_phase_machine_is(work);
}

void protocore_phase_machine_admits_userauth(const embed_u8 *work)
{
    embed_u8 i = PhaseMachineV.admits_userauth_args.i;

    PhaseMachineV.is_args.i = i;
    PhaseMachineV.is_args.p = SSH_PHASE_AUTH;
    protocore_phase_machine_is(work);
}

// RFC 4252 sec 5.1 asks if the server sent SUCCESS. The flag authed records that. The phase does
// not tell it. A re-exchange walks an authenticated connection back through KEXINIT and NEWKEYS
// (RFC 4253 sec 9), and the connection keeps its authentication all the time.
void protocore_phase_machine_auth_complete(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.auth_complete_args.i;

    PhaseMachineV.ok = i < MAX_SSH_CONNS && ssh_sess[i].authed;
}

void protocore_phase_machine_admits_rekey(const embed_u8 *work)
{
    (void)work;
    embed_u8 i = PhaseMachineV.admits_rekey_args.i;

    PhaseMachineV.ok = i < MAX_SSH_CONNS && ssh_sess[i].phase == SSH_PHASE_OPEN && !ssh_sess[i].kex_active;
}

void protocore_phase_machine_is_open(const embed_u8 *work)
{
    embed_u8 i = PhaseMachineV.is_open_args.i;

    PhaseMachineV.is_args.i = i;
    PhaseMachineV.is_args.p = SSH_PHASE_OPEN;
    protocore_phase_machine_is(work);
}
/** @brief The operands and the outcome. */
PhaseMachineVars PhaseMachineV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
