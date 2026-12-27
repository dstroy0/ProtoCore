// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file syslog.h
 * @brief The syslog originator (RFC 5424), carried one message per UDP datagram (RFC 5426).
 *
 * RFC 5424 sec 3 names the ends: an originator "generates syslog content to be carried in a
 * message", a collector "gathers syslog content for further analysis". This module is the
 * originator, and the collector is a UDP endpoint on the well-known port 514 (RFC 5426 sec 3.3).
 *
 * RFC 5424 sec 6 gives the message:
 *
 *     SYSLOG-MSG = HEADER SP STRUCTURED-DATA [SP MSG]
 *     HEADER     = PRI VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID
 *
 * The line built here is `<PRIVAL>1 - HOSTNAME APP-NAME - - - MSG`. VERSION is "1" (sec 6.2.2),
 * PRIVAL is Facility * 8 + Severity in 0..191 (sec 6.2.1), and TIMESTAMP (sec 6.2.3), PROCID
 * (sec 6.2.6), MSGID (sec 6.2.7) and STRUCTURED-DATA (sec 6.3) are each the NILVALUE "-"
 * (sec 6, `NILVALUE = "-"`). MSG is MSG-ANY, the caller's octets with no leading BOM (sec 6.4).
 *
 * RFC 5426 sec 3.1: one syslog message per datagram, no additional data in the payload. Nothing is
 * acknowledged (RFC 5426 sec 4.1). Thus a send reports only that the stack took the octets.
 *
 * @ref PROTOCORE_SYSLOG_MSG_MAX bounds the line a log builds; RFC 5426 sec 3.2 puts the receiver floor
 * at 480 octets for IPv4 and 1180 for IPv6. A line that does not fit reports 0 bytes and no
 * datagram leaves.
 *
 * HOSTNAME and APP-NAME are copied into fixed storage at init. Thus nothing a caller passes has to
 * outlive the call.
 *
 * The module exports one symbol, @ref Syslog. Everything in syslog.c has internal linkage.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SYSLOG_H
#define PROTOCORE_SYSLOG_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SYSLOG

EMBED_BEGIN_DECLS

/**
 * @brief RFC 5424 sec 6.2.1 Severity, the low three bits of PRIVAL (lower is more severe).
 *
 * The section states these values "are not normative but often used".
 */
EMBED_ENUM_BYTE(SyslogSeverity,
                SYSLOG_EMERG = 0,   ///< Emergency: system is unusable
                SYSLOG_ALERT = 1,   ///< Alert: action must be taken immediately
                SYSLOG_CRIT = 2,    ///< Critical: critical conditions
                SYSLOG_ERR = 3,     ///< Error: error conditions
                SYSLOG_WARNING = 4, ///< Warning: warning conditions
                SYSLOG_NOTICE = 5,  ///< Notice: normal but significant condition
                SYSLOG_INFO = 6,    ///< Informational: informational messages
                SYSLOG_DEBUG = 7,   ///< Debug: debug-level messages
);

/**
 * @brief RFC 5424 sec 6.2.1 Facility, the value PRIVAL multiplies by 8.
 *
 * The section states these values "are not normative but often used".
 */
EMBED_ENUM_BYTE(SyslogFacility,
                SYSLOG_FAC_USER = 1,    ///< user-level messages
                SYSLOG_FAC_DAEMON = 3,  ///< system daemons
                SYSLOG_FAC_LOCAL0 = 16, ///< local use 0 (local0)
                SYSLOG_FAC_LOCAL1 = 17, ///< local use 1 (local1)
                SYSLOG_FAC_LOCAL7 = 23, ///< local use 7 (local7)
);

/** @brief RFC 5426 sec 3.3: the collector endpoint every datagram is sent to. */
typedef struct
{
    const char *addr; ///< the collector's address as text, v4 or v6, parsed once by an init
    embed_u16 port;   ///< its UDP port; 514 is the well-known one
} SyslogCollectorArgs;

/** @brief RFC 5424 sec 6.2: the HEADER fields a line carries, less the per-record Severity. */
typedef struct
{
    const char *hostname;    ///< HOSTNAME (sec 6.2.4); EMBED_NULL or "" emits the NILVALUE "-"
    const char *app_name;    ///< APP-NAME (sec 6.2.5); EMBED_NULL or "" emits the NILVALUE "-"
    SyslogFacility facility; ///< the Facility half of PRIVAL (sec 6.2.1)
} SyslogHeaderArgs;

/** @brief One record: the Severity half of PRIVAL (RFC 5424 sec 6.2.1) and its MSG (sec 6.4). */
typedef struct
{
    SyslogSeverity severity; ///< the Severity half of PRIVAL
    const char *msg;         ///< MSG-ANY, free-form octets; EMBED_NULL emits an empty MSG
} SyslogRecordArgs;

/** @brief Where a formatted SYSLOG-MSG lands. */
typedef struct
{
    char *out;      ///< the buffer a format writes the line into
    embed_word cap; ///< how much room it has, the NUL included
} SyslogLineArgs;

/**
 * @brief The syslog originator.
 *
 * A caller sets the members a call takes, invokes it through ::Syslog, and reads the outcome off
 * the same handle.
 *
 * No slot member: one originator sends to one collector. Thus no call names a row.
 *
 * @var SyslogVars::collector
 *                             the collector an init parses and a log sends to (RFC 5426 sec 3.3)
 * @var SyslogVars::header
 *                             the HEADER fields a format stamps (RFC 5424 sec 6.2)
 * @var SyslogVars::record
 *                             the Severity and MSG one record carries (RFC 5424 sec 6.2.1, sec 6.4)
 * @var SyslogVars::line
 *                             the buffer a format writes into
 * @var SyslogVars::ok
 *                             a call's true/false outcome
 * @var SyslogVars::n
 *                             the SYSLOG-MSG length a format wrote, excluding the NUL, 0 if it did not fit
 * @var SyslogNs::init
 *                           parse the collector address and copy HOSTNAME, APP-NAME and Facility into storage
 * @var SyslogNs::format
 *                           build one SYSLOG-MSG from @c header and @c record into @c line
 * @var SyslogNs::log
 *                           stamp the stored HEADER fields onto @c header, format into the client's
 *                           scratch, and send that one message as one datagram (RFC 5426 sec 3.1)
 */
typedef struct
{
    SyslogCollectorArgs collector; ///< where the datagrams go
    SyslogHeaderArgs header;       ///< what every line's HEADER says
    SyslogRecordArgs record;       ///< what one record says
    SyslogLineArgs line;           ///< where the formatted line lands
    embed_bool ok;
    embed_word n;
} SyslogVars;

/** @brief The operands and the outcome. */
extern SyslogVars SyslogV;

/** @brief The entries. */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const format)(const embed_u8 *work);
    void (*const log)(embed_u8 *work);
} SyslogNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SyslogV, or a region of the borrow at a fixed offset.
void protocore_syslog_init(embed_u8 *work);
void protocore_syslog_format(const embed_u8 *work);
void protocore_syslog_log(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Syslog.init(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SyslogNs Syslog __attribute__((unused)) = {
    .init = protocore_syslog_init,
    .format = protocore_syslog_format,
    .log = protocore_syslog_log,
};

/**
 * @brief The PROTOCORE_SYSLOG_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_syslog_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SYSLOG

#endif // PROTOCORE_SYSLOG_H
