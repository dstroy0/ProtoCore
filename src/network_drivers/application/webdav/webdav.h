// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_WEBDAV_H
#define PROTOCORE_WEBDAV_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file webdav.h
 * @brief WebDAV wire format (RFC 4918): method classification, header parsing,
and the 207 Multi-Status XML builder.
 *
 * This header declares the part with no socket and no file system, and a host test runs it. The part that serves a
 * request from a file system is in server/io/webdav_handler/webdav_handler.h.
 *
 * The scope is class 1 of RFC 4918, with a PROPFIND of Depth 0 or 1, and class 2 with its locks. A write to a locked
 * resource needs the lock token in its If header, or it gets a 423. The server stores no property. Thus a PROPPATCH
 * gets a 207 with a 403 for each property. A PUT body goes straight to the file, and BODY_BUF_SIZE does not bound it.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */

// PROTOCORE_WEBDAV_BORROW, the bytes of this module, has its value in protocore_config.h, which adds it to its arena.
// Its size and its offset are each a static_assert. Thus a feature combination that does not fit fails to compile, and
// does not overrun at run time.

/** @brief Depth: infinity sentinel (a lone constant). */
#define PROTOCORE_DAV_DEPTH_INFINITY 0x7fffffff

/** @brief Maximum concurrent locks (fixed - a small structural bound, not a per-board tunable). */
#define PROTOCORE_DAV_LOCK_MAX 8

/** @brief Maximum length of the path of a lock, with the NUL. */
#define PROTOCORE_DAV_LOCK_PATH_MAX 128

/** @brief Maximum length of a lock token, with the NUL (e.g. "opaquelocktoken:xxxxxxxx-pc"). */
#define PROTOCORE_DAV_LOCK_TOKEN_MAX 48

/** @brief WebDAV request methods recognized by the server. */
EMBED_ENUM_BYTE(WebDavMethod, DAV_M_OPTIONS, DAV_M_GET, DAV_M_HEAD, DAV_M_PUT, DAV_M_DELETE, DAV_M_PROPFIND,
                DAV_M_PROPPATCH, DAV_M_MKCOL, DAV_M_COPY, DAV_M_MOVE, DAV_M_LOCK, DAV_M_UNLOCK,
                DAV_M_UNSUPPORTED ///< Anything else - answered 405 Method Not Allowed.
);

/** @brief One active lock (RFC 4918 §6.4). */
typedef struct
{
    char path[PROTOCORE_DAV_LOCK_PATH_MAX];   ///< the path of the resource, with no '/' at its end
    char token[PROTOCORE_DAV_LOCK_TOKEN_MAX]; ///< the lock token (an opaquelocktoken URI)
    embed_bool exclusive;                     ///< exclusive-write (true) or shared (false)
    embed_bool depth_infinity; ///< the lock covers the whole subtree (Depth: infinity) vs just the resource
    embed_bool active;         ///< false = this entry is free
    embed_u32 expiry_s;        ///< monotonic second the lock expires (0 = no timeout); swept by _sweep
    int root;                  ///< the filesystem root of the resource. Two stores can have the same path
} DavLock;

/** @brief The server-global lock table (one instance, not per-connection). */
typedef struct
{
    DavLock locks[PROTOCORE_DAV_LOCK_MAX];
    int root; ///< the root of the paths that the calls take. A lock of another root covers none of them
} DavLockTable;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    WebDavMethod (*method)(const embed_u8 *, const char *);
    int (*depth)(const embed_u8 *, const char *, int);
    embed_word (*xml_escape)(const embed_u8 *, char *, embed_word, const char *);
    embed_bool (*dest_path)(const embed_u8 *, const char *, char *, embed_word);
    embed_word (*ms_begin)(const embed_u8 *, char *, embed_word, embed_word);
    embed_word (*ms_entry)(const embed_u8 *, char *, embed_word, embed_word, const char *, embed_bool, embed_u32,
                           const char *, const char *);
    embed_word (*ms_end)(const embed_u8 *, char *, embed_word, embed_word);
    embed_word (*proppatch_ms)(const embed_u8 *, char *, embed_word, const char *, const char *, embed_word);
    void (*lock_init)(const embed_u8 *, DavLockTable *);
    const DavLock *(*lock_acquire)(const embed_u8 *, DavLockTable *, const char *, const char *, embed_bool, embed_bool,
                                   embed_u32);
    embed_word (*lock_sweep)(const embed_u8 *, DavLockTable *, embed_u32);
    const DavLock *(*lock_refresh)(const embed_u8 *, DavLockTable *, const char *, embed_u32);
    const DavLock *(*lock_find)(const embed_u8 *, const DavLockTable *, const char *);
    embed_bool (*lock_release)(const embed_u8 *, DavLockTable *, const char *);
    const DavLock *(*lock_of)(const embed_u8 *, const DavLockTable *, const char *, const char *);
    void (*lock_drop)(const embed_u8 *, DavLockTable *, const char *);
    embed_bool (*lock_can_write)(const embed_u8 *, const DavLockTable *, const char *, const char *, embed_bool);
    embed_bool (*if_token)(const embed_u8 *, const char *, char *, embed_word);
} WebdavNs;
PROTOCORE_NS_LAYOUT(WebdavNs, method, depth, xml_escape, dest_path, ms_begin, ms_entry, ms_end, proppatch_ms, lock_init,
                    lock_acquire, lock_sweep, lock_refresh, lock_find, lock_release, lock_of, lock_drop, lock_can_write,
                    if_token);

/**
 * @brief Classify an HTTP method token (e.g. "PROPFIND") into a WebDavMethod.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param m M
 * @return The WebDavMethod.
 */
WebDavMethod protocore_webdav_method(const embed_u8 *work, const char *m);
/**
 * @brief Parse a Depth header value ("0", "1", or "infinity").
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param depth_hdr Depth hdr
 * @param dflt Dflt
 * @return 0, 1, or PROTOCORE_DAV_DEPTH_INFINITY; @p dflt when @p depth_hdr is null/empty.
 */
int protocore_webdav_depth(const embed_u8 *work, const char *depth_hdr, int dflt);
/**
 * @brief XML-escape src into dst (`&`, `<`, `>`, `"`, `'`).
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param dst Dst
 * @param cap Cap
 * @param src Src
 * @return length written (NUL-terminated; truncated to fit @p cap).
 */
embed_word protocore_webdav_xml_escape(const embed_u8 *work, char *dst, embed_word cap, const char *src);
/**
 * @brief Extract and percent-decode the path of a Destination header.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param destination Destination
 * @param out Out
 * @param cap Cap
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_webdav_dest_path(const embed_u8 *work, const char *destination, char *out, embed_word cap);
/**
 * @brief Write the XML prolog and the open `<multistatus>` element.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param len Len
 * @return The embed_word.
 */
embed_word protocore_webdav_ms_begin(const embed_u8 *work, char *buf, embed_word cap, embed_word len);
/**
 * @brief Append one `<response>` for a resource.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param len Len
 * @param href the resource's URL path (XML-escaped here)
 * @param is_collection true for a directory (emits `<collection/>`)
 * @param size content length (files only)
 * @param rfc1123_mtime Last-Modified string, or "" to omit
 * @param content_type MIME type (files only), or "" to omit
 * @return The embed_word.
 */
embed_word protocore_webdav_ms_entry(const embed_u8 *work, char *buf, embed_word cap, embed_word len, const char *href,
                                     embed_bool is_collection, embed_u32 size, const char *rfc1123_mtime,
                                     const char *content_type);
/**
 * @brief Close the `<multistatus>` element.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param cap Cap
 * @param len Len
 * @return The embed_word.
 */
embed_word protocore_webdav_ms_end(const embed_u8 *work, char *buf, embed_word cap, embed_word len);
/**
 * @brief Build the whole 207 Multi-Status body of the answer to a PROPPATCH.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf destination buffer (whole document, NUL-terminated)
 * @param cap buffer capacity
 * @param href the resource path (XML-escaped here)
 * @param body the PROPPATCH request body (it can have no NUL)
 * @param body_len length of body
 * @return bytes written, or 0 if the document did not fit @p cap.
 */
embed_word protocore_webdav_proppatch_ms(const embed_u8 *work, char *buf, embed_word cap, const char *href,
                                         const char *body, embed_word body_len);
/**
 * @brief Reset a lock table. It then has no lock.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t T
 */
void protocore_webdav_lock_init(const embed_u8 *work, DavLockTable *t);
/**
 * @brief Acquire a lock on path with the caller-supplied token (RFC 4918 .
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t T
 * @param path Path
 * @param token Token
 * @param exclusive Exclusive
 * @param depth_infinity Depth infinity
 * @param expiry_s the monotonic second the lock expires (0 = no timeout); protocore_dav_lock_sweep drops a
 * @return The const DavLock *.
 */
const DavLock *protocore_webdav_lock_acquire(const embed_u8 *work, DavLockTable *t, const char *path, const char *token,
                                             embed_bool exclusive, embed_bool depth_infinity, embed_u32 expiry_s);
/**
 * @brief Expire and drop every lock whose timeout passed (RFC 4918 .
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t T
 * @param now_s the caller's current monotonic second
 * @return The embed_word.
 */
embed_word protocore_webdav_lock_sweep(const embed_u8 *work, DavLockTable *t, embed_u32 now_s);
/**
 * @brief Set the end of the lock with token @p token to @p new_expiry_s (RFC 4918 sec 9.10.2).
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t T
 * @param token Token
 * @param new_expiry_s New expiry s
 * @return The const DavLock *.
 */
const DavLock *protocore_webdav_lock_refresh(const embed_u8 *work, DavLockTable *t, const char *token,
                                             embed_u32 new_expiry_s);
/**
 * @brief Find a lock that covers @p path: one on it, or one with Depth infinity above it.
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t T
 * @param path Path
 * @return The const DavLock *.
 */
const DavLock *protocore_webdav_lock_find(const embed_u8 *work, const DavLockTable *t, const char *path);
/**
 * @brief Release the lock whose token equals token (UNLOCK). true if one was .
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t T
 * @param token Token
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_webdav_lock_release(const embed_u8 *work, DavLockTable *t, const char *token);
/**
 * @brief Find the lock that has token @p token and covers @p path (RFC 4918 sec 9.10.2, sec 9.11).
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t The lock table.
 * @param path The path of the resource.
 * @param token The lock token, with no angle brackets.
 * @return The lock, or EMBED_NULL when no lock of the resource has the token.
 */
const DavLock *protocore_webdav_lock_of(const embed_u8 *work, const DavLockTable *t, const char *path,
                                        const char *token);
/**
 * @brief Drop each lock whose root is @p path or is under it, after the resource went away (RFC 4918 sec 9.6).
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t The lock table.
 * @param path The path of the resource.
 */
void protocore_webdav_lock_drop(const embed_u8 *work, DavLockTable *t, const char *path);
/**
 * @brief Find whether the locks let a request change @p path (RFC 4918 sec 7).
 *
 * A change of the contents needs the token of one lock that covers the path. A request that makes, replaces or removes
 * the resource changes its parent and each resource under it. Thus it also needs the token of a lock on the parent, and
 * of each lock under the path.
 *
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param t The lock table.
 * @param path The path of the resource.
 * @param if_header The If header of the request, or EMBED_NULL.
 * @param member True when the request makes, replaces or removes the resource.
 * @return EMBED_TRUE when the request can go on.
 */
embed_bool protocore_webdav_lock_can_write(const embed_u8 *work, const DavLockTable *t, const char *path,
                                           const char *if_header, embed_bool member);
/**
 * @brief Extract the first lock token from an If header value (RFC 4918 .
 * @param work PROTOCORE_WEBDAV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param if_header If header
 * @param out Out
 * @param cap Cap
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_webdav_if_token(const embed_u8 *work, const char *if_header, char *out, embed_word cap);

/** @brief Module namespace. */
PROTOCORE_NS WebdavNs Webdav PROTOCORE_UNUSED = {.method = protocore_webdav_method,
                                                 .depth = protocore_webdav_depth,
                                                 .xml_escape = protocore_webdav_xml_escape,
                                                 .dest_path = protocore_webdav_dest_path,
                                                 .ms_begin = protocore_webdav_ms_begin,
                                                 .ms_entry = protocore_webdav_ms_entry,
                                                 .ms_end = protocore_webdav_ms_end,
                                                 .proppatch_ms = protocore_webdav_proppatch_ms,
                                                 .lock_init = protocore_webdav_lock_init,
                                                 .lock_acquire = protocore_webdav_lock_acquire,
                                                 .lock_sweep = protocore_webdav_lock_sweep,
                                                 .lock_refresh = protocore_webdav_lock_refresh,
                                                 .lock_find = protocore_webdav_lock_find,
                                                 .lock_release = protocore_webdav_lock_release,
                                                 .lock_of = protocore_webdav_lock_of,
                                                 .lock_drop = protocore_webdav_lock_drop,
                                                 .lock_can_write = protocore_webdav_lock_can_write,
                                                 .if_token = protocore_webdav_if_token};

EMBED_END_DECLS

#endif // PROTOCORE_WEBDAV_H
