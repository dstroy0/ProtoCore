// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file webdav_handler.h
 * @brief WebDAV request handling against a mounted filesystem (RFC 4918).
 *
 * The server half of WebDAV. It resolves a request path against a ROUTE_DAV mount, dispatches the
 * method, walks directories for PROPFIND, and streams a PUT body to the file. The wire format it
 * speaks - method classification, Depth parsing, the 207 Multi-Status builder, and the lock table -
 * is the pure codec in network_drivers/application/webdav/webdav.h, which this file calls.
 *
 * dav(), the mount call an application makes, is public API and is declared in protocore.h.
 */

#ifndef PROTOCORE_WEBDAV_HANDLER_H
#define PROTOCORE_WEBDAV_HANDLER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_WEBDAV

EMBED_BEGIN_DECLS

// PROTOCORE_WEBDAV_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its arena. A
// caller takes them once, and passes the pointer to every call. This module alone sets their layout, and this
// file never names it.

/** @brief HttpReq, as the caller already knows it. */
struct HttpReq;

/** @brief What try_serve_dav takes: slot_id, req. */
typedef struct
{
    embed_u8 slot_id;
    struct HttpReq *req;
} DavTryServeDavArgs;

/**
 * @brief WebDAV request handling against a mounted filesystem (RFC 4918).
 *
 * A caller sets the members a call takes, invokes it through ::Dav with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Dav.try_serve_dav_args.slot_id = ...;
 *   Dav.try_serve_dav_args.req = ...;
 *   Dav.try_serve_dav(work);
 *   // Result: Dav.ok
 * @endcode
 *
 * @var DavVars::try_serve_dav_args
 *                                   what try_serve_dav takes: slot_id, req
 * @var DavVars::ok
 *                   a call's true/false outcome
 * @var DavNs::try_serve_dav
 *                            if req matches a ROUTE_DAV mount, handle it as WebDAV and return ...
 * @var DavNs::reset
 *                            drop each lock; protocore_server_reset() calls it, and the mounts end there too
 *
 * @c work is PROTOCORE_WEBDAV_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */
typedef struct
{
    DavTryServeDavArgs try_serve_dav_args;
    embed_bool ok;
} DavVars;

/** @brief The operands and the outcome. */
extern DavVars DavV;

/** @brief The entries. */
typedef struct
{
    void (*const try_serve_dav)(embed_u8 *work);
    void (*const reset)(embed_u8 *work);
} DavNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in DavV, or a region of the borrow at a fixed offset.
void protocore_dav_try_serve_dav(embed_u8 *work);
void protocore_dav_reset(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Dav.try_serve_dav(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const DavNs Dav __attribute__((unused)) = {
    .try_serve_dav = protocore_dav_try_serve_dav,
    .reset = protocore_dav_reset,
};

/**
 * @brief The PROTOCORE_WEBDAV_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_webdav_handler_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_WEBDAV

#endif // PROTOCORE_WEBDAV_HANDLER_H
