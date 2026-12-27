// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file config_io.h
 * @brief Schema-driven config export / restore (PROTOCORE_ENABLE_CONFIG_IO).
 *
 * The app declares a fixed schema - an array of {key, type} fields - and this
 * service serializes their current values from the config store to a portable
 * `key=value` text blob (one field per line) for backup / migration, and parses
 * such a blob back into the store for restore / bulk provisioning. Schema-driven
 * (and not enumerating NVS) keeps it deterministic and zero-heap; the
 * serialize / parse round-trip is host-tested against the in-memory config store.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CONFIG_IO_H
#define PROTOCORE_CONFIG_IO_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_CONFIG_IO

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief Type of a config field (selects the typed get/set used). */
EMBED_ENUM_BYTE(protocore_cfg_type,
                PROTOCORE_CFG_STR = 0, ///< null-terminated string.
                PROTOCORE_CFG_U32 = 1, ///< unsigned 32-bit integer (serialized as decimal).
);

/** @brief One field in an export/restore schema. */
typedef struct
{
    const char *key;         ///< config-store key (<= 15 chars).
    protocore_cfg_type type; ///< the field's value type.
} protocore_cfg_field;

/** @brief What export takes: ns, fields, n, out, cap. */
typedef struct
{
    const char *ns;
    const protocore_cfg_field *fields;
    embed_word n;
    char *out;
    embed_word cap;
} ConfigIoExportArgs;

/** @brief What import takes: ns, fields, n, text, len. */
typedef struct
{
    const char *ns;
    const protocore_cfg_field *fields;
    embed_word n;
    const char *text;
    embed_word len;
} ConfigIoImportArgs;

/**
 * @brief Schema-driven config export / restore (PROTOCORE_ENABLE_CONFIG_IO). The app declares a fixed schema - an ...
 *
 * A caller sets the members a call takes, invokes it through ::ConfigIo with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   ConfigIo.export_args.ns = ...;
 *   ConfigIo.export_args.fields = ...;
 *   ConfigIo.export_args.n = ...;
 *   ConfigIo.export_args.out = ...;
 *   ConfigIo.export_args.cap = ...;
 *   ConfigIo.export_lines(work);
 *   // Result: ConfigIo.n
 * @endcode
 *
 * @var ConfigIoVars::export_args
 *                                 what export takes: ns, fields, n, out, cap
 * @var ConfigIoVars::import_args
 *                                 what import takes: ns, fields, n, text, len
 * @var ConfigIoVars::ok
 *                        a call's true/false outcome
 * @var ConfigIoVars::n
 *                       characters written, or 0 on a too-small buffer / failure ...
 * @var ConfigIoNs::export_lines
 *                                export the schema's current values from namespace ns as `key=value` ...
 * @var ConfigIoNs::import_lines
 *                                import `key=value` lines from text into namespace ns, writing each ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    ConfigIoExportArgs export_args;
    ConfigIoImportArgs import_args;
    embed_bool ok;
    int n;
} ConfigIoVars;

/** @brief The operands and the outcome. */
extern ConfigIoVars ConfigIoV;

/** @brief The entries. */
typedef struct
{
    void (*const export_lines)(const embed_u8 *work);
    void (*const import_lines)(const embed_u8 *work);
} ConfigIoNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ConfigIoV, or a region of the borrow at a fixed offset.
void protocore_config_io_export(const embed_u8 *work);
void protocore_config_io_import(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `ConfigIo.export_lines(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ConfigIoNs ConfigIo __attribute__((unused)) = {
    .export_lines = protocore_config_io_export,
    .import_lines = protocore_config_io_import,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CONFIG_IO

#endif // PROTOCORE_CONFIG_IO_H
