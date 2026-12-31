// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file audit_log.h
 * @brief Tamper-evident, hash-chained audit log (PROTOCORE_ENABLE_AUDIT_LOG).
 *
 * An append-only security log where each entry carries
 * `hash = SHA-256(prev_hash || seq || ts || category || msg)`, chaining every
 * record to its predecessor. Altering, reordering, or deleting any retained
 * record breaks the chain, which protocore_audit_verify() detects in O(n). All
 * storage is a fixed RAM ring of PROTOCORE_AUDIT_LOG_ENTRIES records (no heap,
 * bounded latency); when it wraps, the evicted record's hash becomes a moving
 * chain anchor. Thus the *retained window* still verifies end-to-end.
 *
 * **Durability / forwarding.** The RAM ring is only the recent window for query
 * and verification. Install a sink with protocore_audit_set_sink() to forward every
 * record, at the moment it is created (before it can ever be evicted), to a
 * durable or remote store - an SD-card file, a syslog / HTTP log service, a
 * serial console. Because the sink receives the full record including its chain
 * hash, the external store preserves the same tamper-evident chain. Use
 * protocore_audit_format() to render a record as one JSON line for that sink.
 *
 * Pure and host-tested (the chain is the same on host and ESP32; SHA-256 comes
 * from protocore_sha256, hardware-accelerated on ESP32). Single-accessor like the log
 * buffer: append from one context (a worker / loop), not concurrently.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_AUDIT_LOG_H
#define PROTOCORE_AUDIT_LOG_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_AUDIT_LOG

EMBED_BEGIN_DECLS

// PROTOCORE_AUDIT_LOG_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena.
// A caller takes them once, and passes the pointer to every call. This module alone sets their layout, and
// this file never names it.

#define PROTOCORE_AUDIT_HASH_LEN 32

/** @brief Standard audit event categories (extend with your own values). */
EMBED_ENUM_BYTE(protocore_audit_cat,
                PROTOCORE_AUDIT_SYSTEM = 0,    ///< Boot, shutdown, time change, generic.
                PROTOCORE_AUDIT_AUTH = 1,      ///< Authentication success (login).
                PROTOCORE_AUDIT_AUTH_FAIL = 2, ///< Authentication failure.
                PROTOCORE_AUDIT_ACCESS = 3,    ///< Resource access (request served / denied).
                PROTOCORE_AUDIT_CONFIG = 4,    ///< Configuration change.
                PROTOCORE_AUDIT_ADMIN = 5,     ///< Privileged / administrative action.
);

/** @brief One audit record. seq is monotonic and never reused across evictions. */
typedef struct
{
    embed_u32 seq;                           ///< Monotonic sequence number (1-based).
    embed_u32 ts;                            ///< Timestamp from protocore_millis() at append.
    protocore_audit_cat category;            ///< audit category (a ::protocore_audit_cat, or a user value cast in).
    char msg[PROTOCORE_AUDIT_MSG_LEN];       ///< Null-terminated message (truncated).
    embed_u8 hash[PROTOCORE_AUDIT_HASH_LEN]; ///< SHA-256(prev_hash || fields).
} protocore_audit_entry;

/** @brief Sink invoked once per record, at append time, for durable forwarding. */
typedef void (*protocore_audit_sink_fn)(const protocore_audit_entry *entry);

/** @brief What set_sink takes. */
typedef struct
{
    protocore_audit_sink_fn sink;
} AuditLogSetSinkArgs;

/** @brief What append takes. */
typedef struct
{
    protocore_audit_cat category;
    const char *msg;
} AuditLogAppendArgs;

/** @brief What at takes. */
typedef struct
{
    embed_u16 i;
} AuditLogAtArgs;

/** @brief What verify takes. */
typedef struct
{
    embed_u32 *first_broken_seq;
} AuditLogVerifyArgs;

/** @brief What cat_name takes. */
typedef struct
{
    protocore_audit_cat category;
} AuditLogCatNameArgs;

/** @brief What format takes. */
typedef struct
{
    const protocore_audit_entry *entry;
    char *out;
    embed_word cap;
} AuditLogFormatArgs;

/** @brief What dump_json takes. */
typedef struct
{
    char *out;
    embed_word cap;
} AuditLogDumpJsonArgs;
typedef struct
{
    AuditLogSetSinkArgs set_sink_args;
    AuditLogAppendArgs append_args;
    AuditLogAtArgs at_args;
    AuditLogVerifyArgs verify_args;
    AuditLogCatNameArgs cat_name_args;
    AuditLogFormatArgs format_args;
    AuditLogDumpJsonArgs dump_json_args;
    embed_bool ok;
    embed_u32 ms; // NOSONAR(c:S1117): C keeps the names of members apart from the globals
    embed_u16 value;
    const protocore_audit_entry *ptr;
    const char *text;
    int n;
} AuditLogVars;

/** @brief The operands and the outcome. */
extern AuditLogVars AuditLogV;

/** @brief The entries. */
typedef struct
{
    void (*const reset)(embed_u8 *work);
    void (*const set_sink)(embed_u8 *work);
    void (*const append)(embed_u8 *work);
    void (*const count)(embed_u8 *work);
    void (*const at)(embed_u8 *work);
    void (*const verify)(embed_u8 *work);
    void (*const cat_name)(const embed_u8 *work);
    void (*const format)(const embed_u8 *work);
    void (*const dump_json)(embed_u8 *work);
} AuditLogNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in AuditLogV, or a region of the borrow at a fixed offset.
void protocore_audit_log_reset(embed_u8 *work);
void protocore_audit_log_set_sink(embed_u8 *work);
void protocore_audit_log_append(embed_u8 *work);
void protocore_audit_log_count(embed_u8 *work);
void protocore_audit_log_at(embed_u8 *work);
void protocore_audit_log_verify(embed_u8 *work);
void protocore_audit_log_cat_name(const embed_u8 *work);
void protocore_audit_log_format(const embed_u8 *work);
void protocore_audit_log_dump_json(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `AuditLog.reset(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const AuditLogNs AuditLog EMBED_UNUSED = {
    .reset = protocore_audit_log_reset,
    .set_sink = protocore_audit_log_set_sink,
    .append = protocore_audit_log_append,
    .count = protocore_audit_log_count,
    .at = protocore_audit_log_at,
    .verify = protocore_audit_log_verify,
    .cat_name = protocore_audit_log_cat_name,
    .format = protocore_audit_log_format,
    .dump_json = protocore_audit_log_dump_json,
};

/**
 * @brief The PROTOCORE_AUDIT_LOG_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_audit_log_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AUDIT_LOG

#endif // PROTOCORE_AUDIT_LOG_H
