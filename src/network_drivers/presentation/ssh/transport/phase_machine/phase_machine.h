// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file phase_machine.h
 * @brief The handshake phase machine, RFC 4253 sec 4.2 through sec 10.
 *
 * One connection walks the transport layer's own progression, then hands over to RFC 4252:
 *
 *     IDENT (sec 4.2) -> KEXINIT (sec 7.1) -> DH_INIT (sec 8) -> NEWKEYS (sec 7.3)
 *       -> SERVICE (sec 10) -> AUTH (RFC 4252) -> OPEN (RFC 4254)
 *
 * and sec 9 sends an established connection back to KEXINIT for a re-exchange. Each advance
 * function has the name of the RFC event that causes it. Only the advance functions write the
 * phase. The admits functions are the questions that the dispatch asks before it acts on a message.
 */

#ifndef PROTOCORE_TRANSPORT_PHASE_MACHINE_H
#define PROTOCORE_TRANSPORT_PHASE_MACHINE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief SSH connection lifecycle phase. */
EMBED_ENUM_BYTE(SshPhase,
                SSH_PHASE_IDENT,   ///< Waits for the peer identification string.
                SSH_PHASE_KEXINIT, ///< Waits for the peer KEXINIT.
                SSH_PHASE_DH_INIT, ///< Waits for SSH_MSG_KEXDH_INIT.
                SSH_PHASE_NEWKEYS, ///< Waits for SSH_MSG_NEWKEYS.
                SSH_PHASE_SERVICE, ///< Waits for SERVICE_REQUEST ("ssh-userauth").
                SSH_PHASE_AUTH,    ///< User authentication in progress (RFC 4252).
                SSH_PHASE_OPEN     ///< Authenticated; connection/channel protocol active.
);

/** @brief What get takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineGetArgs;

/** @brief What is takes: i, p. */
typedef struct
{
    embed_u8 i;
    SshPhase p;
} PhaseMachineIsArgs;

/** @brief What reset takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineResetArgs;

/** @brief What ident_done takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineIdentDoneArgs;

/** @brief What kexinit_done takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineKexinitDoneArgs;

/** @brief What kex_done takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineKexDoneArgs;

/** @brief What newkeys_done takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineNewkeysDoneArgs;

/** @brief What service_done takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineServiceDoneArgs;

/** @brief What auth_done takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAuthDoneArgs;

/** @brief What rekey_begin takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineRekeyBeginArgs;

/** @brief What kexinit_out takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineKexinitOutArgs;

/** @brief What newkeys_out takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineNewkeysOutArgs;

/** @brief What window_open takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineWindowOpenArgs;

/** @brief What rekey_wait takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineRekeyWaitArgs;

/** @brief What rekey_waits takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineRekeyWaitsArgs;

/** @brief What admits_ident takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAdmitsIdentArgs;

/** @brief What admits_kexinit takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAdmitsKexinitArgs;

/** @brief What kexinit_needs_reply takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineKexinitNeedsReplyArgs;

/** @brief What admits_kexdh_init takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAdmitsKexdhInitArgs;

/** @brief What admits_newkeys takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAdmitsNewkeysArgs;

/** @brief What admits_service_request takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAdmitsServiceRequestArgs;

/** @brief What admits_userauth takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAdmitsUserauthArgs;

/** @brief What auth_complete takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAuthCompleteArgs;

/** @brief What admits_rekey takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineAdmitsRekeyArgs;

/** @brief What is_open takes: i. */
typedef struct
{
    embed_u8 i;
} PhaseMachineIsOpenArgs;

/**
 * @brief The handshake phase machine, RFC 4253 sec 4.2 through sec 10.
 *
 * A caller sets the members that a call takes, and calls it through ::PhaseMachine with the bytes
 * that it runs out of. The caller then reads the outcome off the same handle.
 *
 * @code{.c}
 *   PhaseMachine.get_args.i = ...;
 *   PhaseMachine.get(work);
 *   // Result: PhaseMachine.value
 * @endcode
 *
 * @var PhaseMachineVars::get_args
 *                                  what get takes: i
 * @var PhaseMachineVars::is_args
 *                                 what is takes: i, p
 * @var PhaseMachineVars::reset_args
 *                                    what reset takes: i
 * @var PhaseMachineVars::ident_done_args
 *                                         what ident_done takes: i
 * @var PhaseMachineVars::kexinit_done_args
 *                                           what kexinit_done takes: i
 * @var PhaseMachineVars::kex_done_args
 *                                       what kex_done takes: i
 * @var PhaseMachineVars::newkeys_done_args
 *                                           what newkeys_done takes: i
 * @var PhaseMachineVars::service_done_args
 *                                           what service_done takes: i
 * @var PhaseMachineVars::auth_done_args
 *                                        what auth_done takes: i
 * @var PhaseMachineVars::rekey_begin_args
 *                                          what rekey_begin takes: i
 * @var PhaseMachineVars::kexinit_out_args
 *                                      what kexinit_out takes: i
 * @var PhaseMachineVars::newkeys_out_args
 *                                      what newkeys_out takes: i
 * @var PhaseMachineVars::window_open_args
 *                                      what window_open takes: i
 * @var PhaseMachineVars::rekey_wait_args
 *                                     what rekey_wait takes: i
 * @var PhaseMachineVars::rekey_waits_args
 *                                      what rekey_waits takes: i
 * @var PhaseMachineVars::admits_ident_args
 *                                           what admits_ident takes: i
 * @var PhaseMachineVars::admits_kexinit_args
 *                                             what admits_kexinit takes: i
 * @var PhaseMachineVars::kexinit_needs_reply_args
 *                                                  what kexinit_needs_reply takes: i
 * @var PhaseMachineVars::admits_kexdh_init_args
 *                                                what admits_kexdh_init takes: i
 * @var PhaseMachineVars::admits_newkeys_args
 *                                             what admits_newkeys takes: i
 * @var PhaseMachineVars::admits_service_request_args
 *                                                     what admits_service_request takes: i
 * @var PhaseMachineVars::admits_userauth_args
 *                                              what admits_userauth takes: i
 * @var PhaseMachineVars::auth_complete_args
 *                                            what auth_complete takes: i
 * @var PhaseMachineVars::admits_rekey_args
 *                                           what admits_rekey takes: i
 * @var PhaseMachineVars::is_open_args
 *                                      what is_open takes: i
 * @var PhaseMachineVars::ok
 *                            a call's true/false outcome
 * @var PhaseMachineVars::value
 *                               the value a call reports
 * @var PhaseMachineNs::get
 *                           the phase of connection i
 * @var PhaseMachineNs::is
 *                          true when connection i is in phase p
 * @var PhaseMachineNs::reset
 *                             start a connection at the identification exchange (RFC 4253 sec 4.2)
 * @var PhaseMachineNs::ident_done
 *                                  the peer identification string is whole (sec 4.2): await KEXINIT (sec 7.1)
 * @var PhaseMachineNs::kexinit_done
 *                                    the two ends agree on the algorithms (sec 7.1): await the exchange of sec 8
 * @var PhaseMachineNs::kex_done
 *                                the exchange produced K and H (sec 8): await NEWKEYS
 * @var PhaseMachineNs::newkeys_done
 *                                    NEWKEYS ended the exchange (sec 7.3): the keys are in use. A first ...
 * @var PhaseMachineNs::service_done
 *                                    the service request named "ssh-userauth", and the server accepted it (sec 10)
 * @var PhaseMachineNs::auth_done
 *                                 authentication completed (RFC 4252 sec 5.1 SUCCESS): the channel ...
 * @var PhaseMachineNs::rekey_begin
 *                                   A key re-exchange begins on an established connection (sec 9)
 * @var PhaseMachineNs::kexinit_out
 *                                   this end framed its KEXINIT (sec 7.1): the window opens
 * @var PhaseMachineNs::newkeys_out
 *                                   this end framed its NEWKEYS (sec 7.3): the window closes
 * @var PhaseMachineNs::window_open
 *                                   true from the KEXINIT of this end to its NEWKEYS. Only the messages of sec 7.1 go
 *                                   out in that time, and each answer of a higher layer waits.
 * @var PhaseMachineNs::rekey_wait
 *                                  a re-exchange is due (sec 9), and waits for a pause in the inbound data
 * @var PhaseMachineNs::rekey_waits
 *                                   true from rekey_wait to the end of that exchange
 * @var PhaseMachineNs::admits_ident
 *                                    RFC 4253 sec 4.2: identification bytes are only read before the ...
 * @var PhaseMachineNs::admits_kexinit
 *                                      RFC 4253 sec 7.1: a KEXINIT starts an exchange. The machine refuses one while an
 *                                      exchange runs, or before the identification strings.
 * @var PhaseMachineNs::kexinit_needs_reply
 *                                           RFC 4253 sec 7.1: does an inbound KEXINIT still need our own in ...
 * @var PhaseMachineNs::admits_kexdh_init
 *                                         RFC 4253 sec 8: KEXDH_INIT is part of an exchange that a KEXINIT started
 * @var PhaseMachineNs::admits_newkeys
 *                                      RFC 4253 sec 7.3: "NEWKEYS ends a key exchange". Thus one outside an ...
 * @var PhaseMachineNs::admits_service_request
 *                                              RFC 4253 sec 10: a service request is only valid once the exchange ...
 * @var PhaseMachineNs::admits_userauth
 *                                       RFC 4252: a userauth request belongs to the authentication phase
 * @var PhaseMachineNs::auth_complete
 *                                     RFC 4252 sec 5.1: the server ignores a request that arrives after SUCCESS
 * @var PhaseMachineNs::admits_rekey
 *                                    RFC 4253 sec 9: a re-exchange starts only on an established ...
 * @var PhaseMachineNs::is_open
 *                               RFC 4254: the channel protocol runs once the connection is open
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    PhaseMachineGetArgs get_args;
    PhaseMachineIsArgs is_args;
    PhaseMachineResetArgs reset_args;
    PhaseMachineIdentDoneArgs ident_done_args;
    PhaseMachineKexinitDoneArgs kexinit_done_args;
    PhaseMachineKexDoneArgs kex_done_args;
    PhaseMachineNewkeysDoneArgs newkeys_done_args;
    PhaseMachineServiceDoneArgs service_done_args;
    PhaseMachineAuthDoneArgs auth_done_args;
    PhaseMachineRekeyBeginArgs rekey_begin_args;
    PhaseMachineKexinitOutArgs kexinit_out_args;
    PhaseMachineNewkeysOutArgs newkeys_out_args;
    PhaseMachineWindowOpenArgs window_open_args;
    PhaseMachineRekeyWaitArgs rekey_wait_args;
    PhaseMachineRekeyWaitsArgs rekey_waits_args;
    PhaseMachineAdmitsIdentArgs admits_ident_args;
    PhaseMachineAdmitsKexinitArgs admits_kexinit_args;
    PhaseMachineKexinitNeedsReplyArgs kexinit_needs_reply_args;
    PhaseMachineAdmitsKexdhInitArgs admits_kexdh_init_args;
    PhaseMachineAdmitsNewkeysArgs admits_newkeys_args;
    PhaseMachineAdmitsServiceRequestArgs admits_service_request_args;
    PhaseMachineAdmitsUserauthArgs admits_userauth_args;
    PhaseMachineAuthCompleteArgs auth_complete_args;
    PhaseMachineAdmitsRekeyArgs admits_rekey_args;
    PhaseMachineIsOpenArgs is_open_args;
    embed_bool ok;
    SshPhase value;
} PhaseMachineVars;

/** @brief The operands and the outcome. */
extern PhaseMachineVars PhaseMachineV;

/** @brief The entries. */
typedef struct
{
    void (*const get)(const embed_u8 *work);
    void (*const is)(const embed_u8 *work);
    void (*const reset)(const embed_u8 *work);
    void (*const ident_done)(const embed_u8 *work);
    void (*const kexinit_done)(const embed_u8 *work);
    void (*const kex_done)(const embed_u8 *work);
    void (*const newkeys_done)(const embed_u8 *work);
    void (*const service_done)(const embed_u8 *work);
    void (*const auth_done)(const embed_u8 *work);
    void (*const rekey_begin)(const embed_u8 *work);
    void (*const kexinit_out)(const embed_u8 *work);
    void (*const newkeys_out)(const embed_u8 *work);
    void (*const window_open)(const embed_u8 *work);
    void (*const rekey_wait)(const embed_u8 *work);
    void (*const rekey_waits)(const embed_u8 *work);
    void (*const admits_ident)(const embed_u8 *work);
    void (*const admits_kexinit)(const embed_u8 *work);
    void (*const kexinit_needs_reply)(const embed_u8 *work);
    void (*const admits_kexdh_init)(const embed_u8 *work);
    void (*const admits_newkeys)(const embed_u8 *work);
    void (*const admits_service_request)(const embed_u8 *work);
    void (*const admits_userauth)(const embed_u8 *work);
    void (*const auth_complete)(const embed_u8 *work);
    void (*const admits_rekey)(const embed_u8 *work);
    void (*const is_open)(const embed_u8 *work);
} PhaseMachineNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PhaseMachineV, or a region of the borrow at a fixed offset.
void protocore_phase_machine_get(const embed_u8 *work);
void protocore_phase_machine_is(const embed_u8 *work);
void protocore_phase_machine_reset(const embed_u8 *work);
void protocore_phase_machine_ident_done(const embed_u8 *work);
void protocore_phase_machine_kexinit_done(const embed_u8 *work);
void protocore_phase_machine_kex_done(const embed_u8 *work);
void protocore_phase_machine_newkeys_done(const embed_u8 *work);
void protocore_phase_machine_service_done(const embed_u8 *work);
void protocore_phase_machine_auth_done(const embed_u8 *work);
void protocore_phase_machine_rekey_begin(const embed_u8 *work);
void protocore_phase_machine_kexinit_out(const embed_u8 *work);
void protocore_phase_machine_newkeys_out(const embed_u8 *work);
void protocore_phase_machine_window_open(const embed_u8 *work);
void protocore_phase_machine_rekey_wait(const embed_u8 *work);
void protocore_phase_machine_rekey_waits(const embed_u8 *work);
void protocore_phase_machine_admits_ident(const embed_u8 *work);
void protocore_phase_machine_admits_kexinit(const embed_u8 *work);
void protocore_phase_machine_kexinit_needs_reply(const embed_u8 *work);
void protocore_phase_machine_admits_kexdh_init(const embed_u8 *work);
void protocore_phase_machine_admits_newkeys(const embed_u8 *work);
void protocore_phase_machine_admits_service_request(const embed_u8 *work);
void protocore_phase_machine_admits_userauth(const embed_u8 *work);
void protocore_phase_machine_auth_complete(const embed_u8 *work);
void protocore_phase_machine_admits_rekey(const embed_u8 *work);
void protocore_phase_machine_is_open(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `PhaseMachine.get(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const PhaseMachineNs PhaseMachine __attribute__((unused)) = {
    .get = protocore_phase_machine_get,
    .is = protocore_phase_machine_is,
    .reset = protocore_phase_machine_reset,
    .ident_done = protocore_phase_machine_ident_done,
    .kexinit_done = protocore_phase_machine_kexinit_done,
    .kex_done = protocore_phase_machine_kex_done,
    .newkeys_done = protocore_phase_machine_newkeys_done,
    .service_done = protocore_phase_machine_service_done,
    .auth_done = protocore_phase_machine_auth_done,
    .rekey_begin = protocore_phase_machine_rekey_begin,
    .kexinit_out = protocore_phase_machine_kexinit_out,
    .newkeys_out = protocore_phase_machine_newkeys_out,
    .window_open = protocore_phase_machine_window_open,
    .rekey_wait = protocore_phase_machine_rekey_wait,
    .rekey_waits = protocore_phase_machine_rekey_waits,
    .admits_ident = protocore_phase_machine_admits_ident,
    .admits_kexinit = protocore_phase_machine_admits_kexinit,
    .kexinit_needs_reply = protocore_phase_machine_kexinit_needs_reply,
    .admits_kexdh_init = protocore_phase_machine_admits_kexdh_init,
    .admits_newkeys = protocore_phase_machine_admits_newkeys,
    .admits_service_request = protocore_phase_machine_admits_service_request,
    .admits_userauth = protocore_phase_machine_admits_userauth,
    .auth_complete = protocore_phase_machine_auth_complete,
    .admits_rekey = protocore_phase_machine_admits_rekey,
    .is_open = protocore_phase_machine_is_open,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

#endif // PROTOCORE_TRANSPORT_PHASE_MACHINE_H
