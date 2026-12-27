// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntp_service.h
 * @brief Optional SNTP wall-clock time sync (PROTOCORE_ENABLE_NTP).
 *
 * Starts a client, reports sync state, and formats the current time.
 *
 * One client, the library's own: it asks a server over the UDP listener, checks the reply echoes the
 * request it answers, and keeps the epoch in its own state; the monotonic clock carries it between
 * syncs and nothing in libc moves. It takes a literal address and not a name - it has no resolver
 * of its own - and reports UTC. Thus the POSIX TZ argument is accepted and ignored.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NTP_SERVICE_H
#define PROTOCORE_NTP_SERVICE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

EMBED_END_DECLS

#if PROTOCORE_ENABLE_NTP

EMBED_BEGIN_DECLS

// PROTOCORE_NTP_SERVICE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief Server this asks when the caller names none. */
#define PROTOCORE_NTP_SERVER1 "pool.ntp.org"

/** @brief Server this falls back to when the caller names none. */
#define PROTOCORE_NTP_SERVER2 "time.nist.gov"

/** @brief What begin takes: tz, server1, server2. */
typedef struct
{
    const char *tz;      ///< POSIX TZ string (e.g. "UTC0", "EST5EDT,M3.2.0,M11.1.0"). EMBED_NULL selects UTC
    const char *server1; ///< Primary NTP server. EMBED_NULL selects PROTOCORE_NTP_SERVER1
    const char *server2; ///< Secondary NTP server. EMBED_NULL selects PROTOCORE_NTP_SERVER2
} NtpServiceBeginArgs;

/** @brief What set_test_epoch takes: epoch. */
typedef struct
{
    embed_i64 epoch;
} NtpServiceSetTestEpochArgs;

/**
 * @brief Optional SNTP wall-clock time sync (PROTOCORE_ENABLE_NTP).
 *
 * A caller sets the members a call takes, invokes it through ::NtpService with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   NtpService.begin_args.tz = ...;
 *   NtpService.begin_args.server1 = ...;
 *   NtpService.begin_args.server2 = ...;
 *   NtpService.begin(work);
 *   // Result: NtpService.ok
 * @endcode
 *
 * @var NtpServiceVars::begin_args
 *                                  what begin takes: tz, server1, server2
 * @var NtpServiceVars::set_test_epoch_args
 *                                           what set_test_epoch takes: epoch
 * @var NtpServiceVars::ok
 *                          true if the client was started; false if disabled at compile time
 * @var NtpServiceVars::value
 *                             the value a call reports
 * @var NtpServiceVars::ms
 *                          the milliseconds a call reports
 * @var NtpServiceNs::begin
 *                           start the SNTP client. Returns immediately; the first sync arrives ...
 * @var NtpServiceNs::synced
 *                            true once a plausible wall-clock time has been obtained from SNTP. ...
 * @var NtpServiceNs::epoch
 *                           current Unix epoch seconds, or 0 if not yet synced (or disabled)
 * @var NtpServiceNs::time_source
 *                                 NTP as a time source for the multi-source registry ...
 * @var NtpServiceNs::set_test_epoch
 *                                    seed the clock without asking a server: the accessors above report ...
 *
 * @c work is PROTOCORE_NTP_SERVICE_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 */
typedef struct
{
    NtpServiceBeginArgs begin_args;
    NtpServiceSetTestEpochArgs set_test_epoch_args;
    embed_bool ok;
    embed_i64 value;
    embed_u32 ms;
} NtpServiceVars;

/** @brief The operands and the outcome. */
extern NtpServiceVars NtpServiceV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(embed_u8 *work);
    void (*const synced)(embed_u8 *work);
    void (*const epoch)(embed_u8 *work);
    void (*const time_source)(embed_u8 *work);
    void (*const set_test_epoch)(embed_u8 *work);
} NtpServiceNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in NtpServiceV, or a region of the borrow at a fixed offset.
void protocore_ntp_service_begin(embed_u8 *work);
void protocore_ntp_service_synced(embed_u8 *work);
void protocore_ntp_service_epoch(embed_u8 *work);
void protocore_ntp_service_time_source(embed_u8 *work);
void protocore_ntp_service_set_test_epoch(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `NtpService.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const NtpServiceNs NtpService __attribute__((unused)) = {
    .begin = protocore_ntp_service_begin,
    .synced = protocore_ntp_service_synced,
    .epoch = protocore_ntp_service_epoch,
    .time_source = protocore_ntp_service_time_source,
    .set_test_epoch = protocore_ntp_service_set_test_epoch,
};

/**
 * @brief The PROTOCORE_NTP_SERVICE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ntp_service_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTP

#endif // PROTOCORE_NTP_SERVICE_H
