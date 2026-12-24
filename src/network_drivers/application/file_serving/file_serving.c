// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file file_serving.c
 * @brief Static file service for PC from a filesystem (GET/HEAD through a mount backend).
 *
 * The conditional-GET validators (ETag / Last-Modified / If-None-Match / If-Modified-Since), byte-range requests (RFC
 * 7233), and pre-compressed .gz variants. Also the cross-loop file-send pump, which pages a large body out with no
 * truncation, and does not block the worker. The shared RFC 1123 date helper (http_rfc1123) is here, because WEBDAV
 * requires FILE_SERVING. Thus this TU is its single home, present in every build.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_FILE_SERVING

#include "network_drivers/application/file_serving/file_serving.h"
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/session/session.h"                 // file_send: the transfer of the connection.
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool: the connection of a response.
#include "server/core/worker/worker.h"                       // The persistent end that holds the state of this module.

#include "cellularum_laboro/cellularum_laboro.h" // The month table, traversal and gzip markers (cellul.find / has).
#include "network_drivers/application/http_range/http_range.h" // http_parse_byte_range, shared with the edge cache.
#include "network_drivers/presentation/http/route/http_route/http_route.h"
#include "network_drivers/transport/tcp/tcp.h" // The conn_pool, protocore_conn_*, and TcpConn/ConnState.
#include "protocore.h"

#include "server/storage/filesystem/filesystem.h" // The protocore_fs_* accessor owns the root, the join and the .. guard.
#include "shared/hex/hex.h"                       // Hex.uri_decode: the escapes of a request path.
#include "shared/http_date/http_date.h"           // HttpDate.format: the IMF-fixdate of a file.
#include "shared/mime/mime.h"                     // The mime_type call, and PROTOCORE_MIME_*.
#include "shared/time_compat/time_compat.h"       // TimeCompat.gmtime: the UTC fields of the date of a file.
#include "verba_scribo/verba_scribo.h"            // The verba_scribo frame builder.

// ---------------------------------------------------------------------------
// File service
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// File-send state - owned here
// ---------------------------------------------------------------------------
//
// A file larger than the TCP send window cannot go out in one dispatch. The call protocore_net_write returns ERR_MEM
// when the window fills, and the rest of the bytes do not go out. The function serve_file_internal sends the headers,
// opens the file, and gives it to this per-connection state. The pump file_send_pump pages out at most
// ConnPool.sndbuf() bytes per worker loop, and continues as the window drains.
//
// One transfer for each connection. Nothing outside this file can name the state. The poll asks
// protocore_file_holds_slot().

/** @brief What this TU owns: the accessor root. The session layer owns the per-connection transfer. */
typedef struct
{
    int root; ///< the accessor root everything here resolves against (see file_root).
} FileCtx;

// Unbound is -1, not the zero static storage would give: root 0 is a valid root. Thus a zeroed field
// would resolve every path against somebody else's storage before file_root() ever ran.
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define FILE_SERVING_OFF_CTX 0u
static_assert(FILE_SERVING_OFF_CTX + sizeof(FileCtx) <= PROTOCORE_FILE_SERVING_BORROW,
              "PROTOCORE_FILE_SERVING_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
static_assert(
    FILE_SERVING_OFF_CTX % _Alignof(FileCtx) == 0,
    "FILE_SERVING_OFF_CTX is not a multiple of alignof(FileCtx) - FILE_SERVING_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define FILE_SERVING_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const FileCtx *)(const void *)((w) + FILE_SERVING_OFF_CTX),                                  \
        default: (FileCtx *)(void *)((w) + FILE_SERVING_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_FILE_SERVING_BORROW persistent bytes
} FileServingOwnCtx;
static FileServingOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(file_serving_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_FILE_SERVING_BORROW));
LocusCarcerum(file_serving_span_site, MMGR_MINIMUM_SECURITY(file_serving_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_file_serving_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_plain_persist_from(&file_serving_span_site.file_serving_span_cells,
                                                             PROTOCORE_FILE_SERVING_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        FILE_SERVING_CTX(s_own.span)->root = -1;
    }
    return s_own.span;
}

// The root of the file service: the whole mount. A static route carries its own subtree as a request-path piece (the
// mount point that mnt_id names). Thus the subtree is part of the request, and not part of the root. Thus one bound
// root serves every static mount that the application registers. It does not spend a root table entry on each
// serve_static() call.
//
// Bound on first use, because the file service has no begin(). A caller can register a route before or after the mount
// setup, and can call serve_file() with no serve_static(). A new bind of a name already bound gives back the same
// handle. Thus this settles after the first call.
static int file_root(uint8_t *work)
{
    if (FILE_SERVING_CTX(work)->root < 0)
    {
        Fs.mount = "/";
        Fs.begin(protocore_filesystem_span());
        FILE_SERVING_CTX(work)->root = Fs.i32;
    }
    return FILE_SERVING_CTX(work)->root;
}

// The entries that this file calls before their definitions.
void protocore_file_serving_file_send_pump(const uint8_t *work);
void protocore_file_serving_http_rfc1123(const uint8_t *work);
void protocore_file_serving_serve_file_internal(uint8_t *work);

void protocore_file_serving_holds_slot(const uint8_t *work)
{
    (void)work;
    uint8_t slot = FileServingV.holds_slot_args.slot;

    FileServingV.ok = file_send[slot].active;
}

// HTTP-date helpers (shared by file serving's Last-Modified / If-Modified-Since and
// WebDAV's getlastmodified / creationdate). WEBDAV requires FILE_SERVING. Thus this is
// the single home for both. Format an epoch as an RFC 1123 GMT date; leaves @p out
// empty when the timestamp is zero/unavailable.
void protocore_file_serving_http_rfc1123(const uint8_t *work)
{
    (void)work;
    int64_t epoch = FileServingV.http_rfc1123_args.epoch;
    char *out = FileServingV.http_rfc1123_args.out;
    size_t cap = FileServingV.http_rfc1123_args.cap;

    out[0] = '\0';
    if (epoch <= 0)
    {
        return;
    }
    // HttpDate writes the IMF-fixdate of RFC 9110 sec 5.6.7, and it writes nothing when the date does not fit.
    HttpDateV.args.epoch = epoch;
    HttpDateV.args.out = out;
    // Explicit cast narrows the room of the caller, which an HTTP date never reaches past 32 bits
    HttpDateV.args.out_cap = (uint32_t)cap;
    HttpDate.format(work);
}

// The unsigned decimal at @p text, after the spaces before it, as sscanf reads "%d". The cursor moves past it.
static embed_bool http_date_number(const char **text, int *out)
{
    const char *at = *text;
    while (*at == ' ')
    {
        at++;
    }
    if (*at < '0' || *at > '9')
    {
        return EMBED_FALSE;
    }
    int value = 0;
    while (*at >= '0' && *at <= '9' && value <= 99999)
    {
        value = (value * 10) + (*at - '0');
        at++;
    }
    *out = value;
    *text = at;
    return EMBED_TRUE;
}

// One literal character at @p text, as sscanf matches a character of its format. The cursor moves past it.
static embed_bool http_date_literal(const char **text, char literal)
{
    if (literal == ' ')
    {
        while (**text == ' ')
        {
            (*text)++;
        }
        return EMBED_TRUE;
    }
    if (**text != literal)
    {
        return EMBED_FALSE;
    }
    (*text)++;
    return EMBED_TRUE;
}

// The run of at most @p cap characters at @p text that are not spaces, after the spaces before it. The call sscanf
// reads the same run for "%3s". @p out takes the run when it is not NULL.
static embed_bool http_date_word(const char **text, char *out, size_t cap)
{
    const char *at = *text;
    while (*at == ' ')
    {
        at++;
    }
    size_t taken = 0;
    while (taken < cap && at[taken] != '\0' && at[taken] != ' ')
    {
        if (out != NULL)
        {
            out[taken] = at[taken];
        }
        taken++;
    }
    if (taken == 0)
    {
        return EMBED_FALSE;
    }
    if (out != NULL)
    {
        out[taken] = '\0';
    }
    *text = at + taken;
    return EMBED_TRUE;
}

// The time of day of an RFC 9110 sec 5.6.7 IMF-fixdate, "08:49:37": the hour, a colon, the minute, a colon,
// the second.
static embed_bool http_date_clock(const char **text, int *hour, int *minute, int *second)
{
    if (!http_date_number(text, hour) || !http_date_literal(text, ':') || !http_date_number(text, minute))
    {
        return EMBED_FALSE;
    }
    return http_date_literal(text, ':') && http_date_number(text, second);
}

// True if a resource last modified at @p mtime is NOT newer than the If-Modified-Since date @p ims of the client (RFC
// 1123 form). Then a conditional GET answers 304. Parses the date by hand (sscanf, no stdlib), and compares the two
// broken-down times field by field. Thus it needs no timegm()/epoch round-trip. Returns false (serve 200) when there is
// no usable date. That is: mtime is 0 (no clock), @p ims is absent, or it does not parse.
static embed_bool http_not_modified_since(int64_t mtime, const char *ims)
{
    if (mtime <= 0 || !ims)
    {
        return EMBED_FALSE;
    }
    char mon[4] = {0};
    int day = 0;
    int year = 0;
    int hh = 0;
    int mm = 0;
    int ss = 0;
    // "Sun, 06 Nov 1994 08:49:37 GMT" - skip the weekday, read the rest.
    const char *at = ims;
    if (!http_date_word(&at, NULL, 3u) || !http_date_literal(&at, ',') || !http_date_number(&at, &day) ||
        !http_date_word(&at, mon, 3u) || !http_date_number(&at, &year) || !http_date_clock(&at, &hh, &mm, &ss))
    {
        return EMBED_FALSE;
    }
    static const char MONTHS[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *mp = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = MONTHS, .cap = sizeof(MONTHS), .other = mon,
                                .other_cap = sizeof(mon), .ci = EMBED_FALSE);
    // Must align to a 3-char month boundary. A malformed token such as "ebM" appears in the table at an offset that is
    // not a multiple of 3. With no alignment test, it parses as a month.
    if (!mp || ((mp - MONTHS) % 3) != 0)
    {
        return EMBED_FALSE;
    }
    int imon = (int)(mp - MONTHS) / 3; // 0-based, as TimeCompatCivil counts the month

    TimeCompatCivil tf;
    TimeCompatV.args.epoch = (uint32_t)mtime;
    TimeCompatV.args.out = &tf;
    TimeCompat.gmtime(protocore_file_serving_span()); // reentrant: never the shared static buffer (worker-safe)
    if (!TimeCompatV.civil_out)
    {
        return EMBED_FALSE;
    }
    // Compare file (tf) vs If-Modified-Since fields, most significant first.
    const int32_t fy = tf.year;
    if (fy != year)
    {
        return fy < year;
    }
    if (tf.month != imon)
    {
        return tf.month < imon;
    }
    if (tf.mday != day)
    {
        return tf.mday < day;
    }
    if (tf.hour != hh)
    {
        return tf.hour < hh;
    }
    if (tf.minute != mm)
    {
        return tf.minute < mm;
    }
    return tf.second <= ss;
}

// RFC 9110 13.1.2: If-None-Match comparison. Supports three forms. "*" matches each current representation. A
// comma-separated list of entity-tags. A weak comparison: an inbound W/"x" matches our strong "x". @p etag is our tag,
// with its quotes.
static embed_bool inm_matches(const char *inm, const char *etag)
{
    // The HTTP/1.x byte parser removes the OWS at the start. A semantic ingress (HTTP/2 / HTTP/3) does NOT, because it
    // gives HPACK/QPACK-decoded values as they are. Thus a `if-none-match: <SP>"abc"` gets here with its whitespace.
    while (*inm == ' ' || *inm == '\t')
    {
        inm++;
    }
    if (inm[0] == '*')
    {
        return EMBED_TRUE; // "*" matches the current representation
    }
    size_t etlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = etag, .cap = 40);
    const char *p = inm;
    while (*p)
    {
        while (*p == ' ' || *p == '\t' || *p == ',')
        {
            p++;
        }
        // At the end of the text the tag is empty and matches nothing. The comma search then finds no comma and stops.
        const char *tag = p;
        if (tag[0] == 'W' && tag[1] == '/') // weak validator: ignore the W/ prefix
        {
            tag += 2;
        }
        if (tag[0] == '"')
        {
            const char *end =
                EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = tag + 1,
                           .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = tag + 1, .cap = MAX_VAL_LEN) + 1u,
                           .other = "\"", .other_cap = sizeof("\""), .ci = EMBED_FALSE);
            if (end && (size_t)(end - tag + 1) == etlen &&
                EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = tag, .other = etag, .cap = etlen, .ci = EMBED_FALSE) ==
                    etlen)
            {
                return EMBED_TRUE;
            }
        }
        const char *comma =
            EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = p,
                       .cap = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = p, .cap = MAX_VAL_LEN) + 1u, .other = ",",
                       .other_cap = sizeof(","), .ci = EMBED_FALSE);
        if (!comma)
        {
            break;
        }
        p = comma + 1;
    }
    return EMBED_FALSE;
}

void protocore_file_serving_serve_file_internal(uint8_t *work)
{
    uint8_t slot_id = FileServingV.serve_file_internal_args.slot_id;
    embed_bool head = FileServingV.serve_file_internal_args.head;
    const char *fs_path = FileServingV.serve_file_internal_args.fs_path;
    const char *content_type = FileServingV.serve_file_internal_args.content_type;
    const char *content_encoding = FileServingV.serve_file_internal_args.content_encoding;

    Fs.path.root = file_root(work);
    Fs.path.dir = fs_path;
    Fs.path.name = "";
    Fs.io.mode = PROTOCORE_MNT_READ;
    Fs.open(protocore_filesystem_span());
    int fh = Fs.i32;
    if (fh < 0)
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }

    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        Fs.io.handle = fh;
        Fs.close(protocore_filesystem_span());
        HttpParser.reset(protocore_http_parser_span(), &http_pool[slot_id]);
        return;
    }

    // Size and mtime come from one stat, and not two calls on the handle. They are two fields of the same directory
    // record. Two separate requests are two lookups of what one read already has.
    protocore_mnt_stat st;
    Fs.path.root = file_root(work);
    Fs.path.dir = fs_path;
    Fs.path.name = "";
    Fs.io.stat = &st;
    Fs.stat(protocore_filesystem_span());
    if (!Fs.ok)
    {
        Fs.io.handle = fh;
        Fs.close(protocore_filesystem_span());
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }
    size_t file_size = (size_t)(st.size);

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    // Optional Content-Encoding line (e.g. gzip for pre-compressed assets).
    char enc_line[40];
    enc_line[0] = '\0';
    if (content_encoding)
    {
        size_t sb_enc_line = 0;
        sb_enc_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = enc_line, .cap = sizeof(enc_line),
                                 .at = sb_enc_line, .text = "Content-Encoding: ");
        sb_enc_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = enc_line, .cap = sizeof(enc_line),
                                 .at = sb_enc_line, .text = content_encoding);
        sb_enc_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = enc_line, .cap = sizeof(enc_line),
                                 .at = sb_enc_line, .text = "\r\n");
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = enc_line, .cap = sizeof(enc_line),
                       .at = sb_enc_line) == 0)
        {
            enc_line[0] = '\0';
        }
    }

#if PROTOCORE_ENABLE_ETAG
    // Conditional GET. A strong validator (ETag) from size + mtime, plus a Last-Modified date validator. A conditional
    // request answers 304 when the If-None-Match of the client matches the ETag. It also answers 304 when its
    // If-Modified-Since is not older than the file. Per RFC 9110, the second rule applies only with no If-None-Match.
    const int64_t mtime = (int64_t)(st.mtime);
    char etag[40];
    size_t sb_etag = 0;
    sb_etag =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag, .cap = sizeof(etag), .at = sb_etag, .text = "\"");
    sb_etag = EMBED_CALL(verba_numerus.hex, VerbaNumerusCfg, .out = etag, .cap = sizeof(etag), .at = sb_etag,
                         .val = (uint64_t)((unsigned)file_size), .min = 1);
    sb_etag =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag, .cap = sizeof(etag), .at = sb_etag, .text = "-");
    sb_etag = EMBED_CALL(verba_numerus.hex, VerbaNumerusCfg, .out = etag, .cap = sizeof(etag), .at = sb_etag,
                         .val = (uint64_t)((unsigned long)mtime), .min = 1);
    sb_etag =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag, .cap = sizeof(etag), .at = sb_etag, .text = "\"");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = etag, .cap = sizeof(etag), .at = sb_etag) == 0)
    {
        etag[0] = '\0';
    }

    char lm_date[40];
    char lastmod_line[17 + sizeof(lm_date)]; // "Last-Modified: " + date + "\r\n" + NUL
    lastmod_line[0] = '\0';
    FileServingV.http_rfc1123_args.epoch = mtime;
    FileServingV.http_rfc1123_args.out = lm_date;
    FileServingV.http_rfc1123_args.cap = sizeof(lm_date);
    protocore_file_serving_http_rfc1123(work);
    if (lm_date[0])
    {
        size_t sb_lastmod_line = 0;
        sb_lastmod_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = lastmod_line, .cap = sizeof(lastmod_line),
                                     .at = sb_lastmod_line, .text = "Last-Modified: ");
        sb_lastmod_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = lastmod_line, .cap = sizeof(lastmod_line),
                                     .at = sb_lastmod_line, .text = lm_date);
        sb_lastmod_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = lastmod_line, .cap = sizeof(lastmod_line),
                                     .at = sb_lastmod_line, .text = "\r\n");
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = lastmod_line, .cap = sizeof(lastmod_line),
                       .at = sb_lastmod_line) == 0)
        {
            lastmod_line[0] = '\0';
        }
    }

    // The code does both reads before the choice, and each is a lookup over the headers of the request. Thus both
    // together cost a scan, and neither can stay in the middle of the conditional.
    const char *http_parser_text =
        HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot_id], "If-None-Match");
    const char *inm = http_parser_text;
    const char *http_parser_text2 =
        HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot_id], "If-Modified-Since");
    const char *ims = http_parser_text2;
    embed_bool not_modified = inm ? inm_matches(inm, etag) : http_not_modified_since(mtime, ims);
    if (not_modified)
    {
        Fs.io.handle = fh;
        Fs.close(protocore_filesystem_span());
        char h304[RESP_HDR_BUF_SIZE];
        size_t sb_h304 = 0;
        sb_h304 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304,
                             .text = "HTTP/1.1 304 Not Modified\r\nETag: ");
        sb_h304 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304, .text = etag);
        sb_h304 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304,
                             .text = "\r\n");
        sb_h304 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304,
                             .text = lastmod_line);
        sb_h304 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304,
                             .text = protocore_resp_cache_control());
        sb_h304 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304,
                             .text = protocore_resp_cors_enabled() ? protocore_resp_cors_header() : "");
        sb_h304 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304, .text = cl);
        sb_h304 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304,
                             .text = "\r\n");
        int n304 = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = h304, .cap = sizeof(h304), .at = sb_h304);
        ConnPoolV.slot = slot_id;
        ConnPoolV.io.data = h304;
        ConnPoolV.io.len = (embed_u16)n304;
        ConnPool.send_flush(protocore_conn_pool_span()); // header-only reply: write and flush in one marshal
        protocore_resp_end(slot_id, 304, 0, keep, /*pre_flushed=*/EMBED_TRUE);
        return;
    }
    char etag_line[48];
    size_t sb_etag_line = 0;
    sb_etag_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag_line, .cap = sizeof(etag_line),
                              .at = sb_etag_line, .text = "ETag: ");
    sb_etag_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag_line, .cap = sizeof(etag_line),
                              .at = sb_etag_line, .text = etag);
    sb_etag_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag_line, .cap = sizeof(etag_line),
                              .at = sb_etag_line, .text = "\r\n");
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = etag_line, .cap = sizeof(etag_line), .at = sb_etag_line) ==
        0)
    {
        etag_line[0] = '\0';
    }
#else
    const char *etag_line = "";
    const char *lastmod_line = "";
#endif

    // Default: full 200 response for the whole file.
    int status = 200;
    size_t body_len = file_size;
    size_t body_off = 0; // file offset the body starts at (nonzero for a Range)
    const char *accept_ranges = "";
    char range_line[64];
    range_line[0] = '\0';

#if PROTOCORE_ENABLE_RANGE
    accept_ranges = "Accept-Ranges: bytes\r\n"; // advertise range support on every file response
    size_t r_start = 0;
    size_t r_end = 0;
    const char *http_parser_text3 = HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot_id], "Range");
    int http_range_n = HttpRange.http_parse_byte_range(work, http_parser_text3, file_size, &r_start, &r_end);
    int rr = http_range_n;
    if (rr < 0)
    {
        // Unsatisfiable range -> 416 with Content-Range: bytes */<size>.
        Fs.io.handle = fh;
        Fs.close(protocore_filesystem_span());
        char h416[RESP_HDR_BUF_SIZE];
        size_t sb_h416 = 0;
        sb_h416 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h416, .cap = sizeof(h416), .at = sb_h416,
                             .text = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */");
        sb_h416 = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = h416, .cap = sizeof(h416), .at = sb_h416,
                             .val = (uint32_t)((unsigned)file_size));
        sb_h416 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h416, .cap = sizeof(h416), .at = sb_h416,
                             .text = "\r\nContent-Length: 0\r\n");
        sb_h416 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h416, .cap = sizeof(h416), .at = sb_h416,
                             .text = protocore_resp_cors_enabled() ? protocore_resp_cors_header() : "");
        sb_h416 =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h416, .cap = sizeof(h416), .at = sb_h416, .text = cl);
        sb_h416 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = h416, .cap = sizeof(h416), .at = sb_h416,
                             .text = "\r\n");
        int n416 = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = h416, .cap = sizeof(h416), .at = sb_h416);
        ConnPoolV.slot = slot_id;
        ConnPoolV.io.data = h416;
        ConnPoolV.io.len = (embed_u16)n416;
        ConnPool.send_flush(protocore_conn_pool_span());
        protocore_resp_end(slot_id, 416, 0, keep, /*pre_flushed=*/EMBED_TRUE);
        return;
    }
    if (rr > 0)
    {
        status = 206;
        body_len = r_end - r_start + 1;
        size_t sb_range_line = 0;
        sb_range_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = range_line, .cap = sizeof(range_line),
                                   .at = sb_range_line, .text = "Content-Range: bytes ");
        sb_range_line = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = range_line, .cap = sizeof(range_line),
                                   .at = sb_range_line, .val = (uint32_t)((unsigned)r_start));
        sb_range_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = range_line, .cap = sizeof(range_line),
                                   .at = sb_range_line, .text = "-");
        sb_range_line = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = range_line, .cap = sizeof(range_line),
                                   .at = sb_range_line, .val = (uint32_t)((unsigned)r_end));
        sb_range_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = range_line, .cap = sizeof(range_line),
                                   .at = sb_range_line, .text = "/");
        sb_range_line = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = range_line, .cap = sizeof(range_line),
                                   .at = sb_range_line, .val = (uint32_t)((unsigned)file_size));
        sb_range_line = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = range_line, .cap = sizeof(range_line),
                                   .at = sb_range_line, .text = "\r\n");
        if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = range_line, .cap = sizeof(range_line),
                       .at = sb_range_line) == 0)
        {
            range_line[0] = '\0';
        }
        // A backend that cannot seek serves the whole representation instead, which keeps the body
        // matching the headers. RFC 9110 14.2 permits a server to ignore Range.
        Fs.io.handle = fh;
        Fs.io.off = (uint64_t)r_start;
        Fs.seek(protocore_filesystem_span());
        if (Fs.ok)
        {
            body_off = r_start;
        }
        else
        {
            status = 200;
            body_len = file_size;
            range_line[0] = '\0';
        }
    }
#endif

    char header[RESP_HDR_BUF_SIZE];
    size_t sb_header = 0;
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "HTTP/1.1 ");
    sb_header = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .sval = (int64_t)(status));
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = " ");
    HttpV.code = status;
    Http.status_text(protocore_http_span());
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = HttpV.text);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "\r\nContent-Type: ");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = content_type);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "\r\nContent-Length: ");
    sb_header = EMBED_CALL(verba_numerus.u32, VerbaNumerusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .val = (uint32_t)((unsigned)body_len));
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "\r\n");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = accept_ranges);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = range_line);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = enc_line);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = etag_line);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = lastmod_line);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = protocore_resp_cache_control());
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = protocore_resp_cors_enabled() ? protocore_resp_cors_header() : "");
    sb_header =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header, .text = cl);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = sizeof(header), .at = sb_header,
                           .text = "\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = sizeof(header), .at = sb_header);
    if (hlen == 0)
    {
        header[0] = '\0';
    }

    ConnPoolV.slot = slot_id;
    ConnPoolV.io.data = header;
    ConnPoolV.io.len = (embed_u16)hlen;
    ConnPool.send(protocore_conn_pool_span());

    // HEAD or empty body: headers only, finish now.
    if (head || body_len == 0)
    {
        Fs.io.handle = fh;
        Fs.close(protocore_filesystem_span());
        protocore_resp_end(slot_id, status, 0, keep, /*pre_flushed=*/EMBED_FALSE);
        return;
    }

    // Hand the body to the cross-loop pump: it pages out at most one send-buffer
    // window now and resumes on later loops as the window drains. Thus a file larger
    // than TCP_SND_BUF is never truncated. The pump owns the file and calls
    // protocore_resp_end() at completion - do not close f or end the response here.
    FileSend *s = &file_send[slot_id];
    s->fh = fh;
    s->off = body_off;
    s->remaining = body_len;
    s->status = status;
    s->total = (int)body_len;
    s->keep = keep;
    s->active = EMBED_TRUE;
    FileServingV.file_send_pump_args.slot_id = slot_id;
    protocore_file_serving_file_send_pump(work);
}

// Page out a pending file response across worker loops: send up to ConnPool.sndbuf() bytes now, and return. The sent
// callback wakes the next loop, and it continues until the whole body is in the queue. Then finish the response.
// Bounded per loop, never truncates, and never blocks the worker.
void protocore_file_serving_file_send_pump(const uint8_t *work)
{
    (void)work;
    uint8_t slot_id = FileServingV.file_send_pump_args.slot_id;

    FileSend *s = &file_send[slot_id];
    if (!s->active)
    {
        return;
    }

    ConnPoolV.slot = slot_id;
    ConnPool.active(protocore_conn_pool_span());
    if (!ConnPoolV.ok)
    {
        // Connection went away mid-transfer: drop the source and the continuation.
        Fs.io.handle = s->fh;
        Fs.close(protocore_filesystem_span());
        s->active = EMBED_FALSE;
        return;
    }

    // A file body that still pages out is active, and not idle. Keep the CONN_TIMEOUT_MS idle sweep off it. Thus a
    // transient send stall on a large file cannot reap the connection during the transfer.
    ConnPoolV.slot = slot_id;
    ConnPool.touch_active(protocore_conn_pool_span());

    uint8_t chunk[FILE_CHUNK_SIZE];
    while (s->remaining > 0)
    {
        ConnPoolV.slot = slot_id;
        ConnPool.sndbuf(protocore_conn_pool_span());
        embed_u16 avail = ConnPoolV.u16;
        if (avail == 0)
        {
            ConnPoolV.slot = slot_id;
            ConnPool.flush(protocore_conn_pool_span()); // push the queued bytes; continue on a later loop
            return;
        }
        size_t want = s->remaining < sizeof(chunk) ? s->remaining : sizeof(chunk);
        if (want > avail)
        {
            want = avail;
        }
        // The backend reports a fault as -1, and end-of-data as 0. Both stop the transfer. The comparison is <=. Thus
        // the code never adds a fault to the offset as a negative count.
        Fs.io.handle = s->fh;
        Fs.io.buf = chunk;
        Fs.io.n = want;
        Fs.read(protocore_filesystem_span());
        int n = Fs.i32;
        if (n <= 0)
        {
            s->remaining = 0; // read error / short file: stop (response will be short)
            break;
        }
        ConnPoolV.slot = slot_id;
        ConnPoolV.io.data = chunk;
        ConnPoolV.io.len = (embed_u16)n;
        ConnPool.send(protocore_conn_pool_span());
        if (!ConnPoolV.ok)
        {
            // Un-read the bytes that did not go out so the next loop resends them. A backend that
            // cannot rewind would resume at the wrong offset. Thus the transfer ends there instead.
            Fs.io.handle = s->fh;
            Fs.io.off = s->off;
            Fs.seek(protocore_filesystem_span());
            if (!Fs.ok)
            {
                Fs.io.handle = s->fh;
                Fs.close(protocore_filesystem_span());
                s->active = EMBED_FALSE;
                s->remaining = 0;
            }
            ConnPoolV.slot = slot_id;
            ConnPool.flush(protocore_conn_pool_span());
            return;
        }
        s->off += (size_t)(n);
        s->remaining -= (size_t)(n);
    }

    // Whole body queued: finish the response (flush, keep-alive/close, log, reset).
    Fs.io.handle = s->fh;
    Fs.close(protocore_filesystem_span());
    s->active = EMBED_FALSE;
    ConnPoolV.slot = slot_id;
    ConnPool.flush(protocore_conn_pool_span());
    protocore_resp_end(slot_id, s->status, s->total, s->keep, /*pre_flushed=*/EMBED_FALSE);
}

void protocore_file_serving_serve_file(uint8_t *work)
{
    uint8_t slot_id = FileServingV.serve_file_args.slot_id;
    const protocore_mnt_backend *file_sys = FileServingV.serve_file_args.file_sys;
    const char *fs_path = FileServingV.serve_file_args.fs_path;
    const char *content_type = FileServingV.serve_file_args.content_type;

    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    FileServingV.serve_file_internal_args.slot_id = slot_id;
    FileServingV.serve_file_internal_args.head = HttpV.ok;
    FileServingV.serve_file_internal_args.file_sys = file_sys;
    FileServingV.serve_file_internal_args.fs_path = fs_path;
    FileServingV.serve_file_internal_args.content_type = content_type;
    FileServingV.serve_file_internal_args.content_encoding = NULL;
    protocore_file_serving_serve_file_internal(work);
}

void protocore_file_serving_serve_static(const uint8_t *work)
{
    (void)work;
    const char *url_prefix = FileServingV.serve_static_args.url_prefix;
    const protocore_mnt_backend *file_sys = FileServingV.serve_static_args.file_sys;
    const char *fs_root = FileServingV.serve_static_args.fs_root;

    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == NULL)
    {
        return;
    }
    // Store the pattern as a wildcard so Http.path_matches() does a prefix match.
    //
    // The code builds the pattern BEFORE it takes a route entry, because a prefix that does not fit must not register.
    // A truncation of an over-long prefix drops the '*'. That turns a subtree mount into an exact-match route, for a
    // path that the caller never named. A route that serves the wrong resource is worse than no route.
    char pat[MAX_PATH_LEN];
    size_t n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = url_prefix, .cap = MAX_PATH_LEN);
    size_t sb_pat = 0;
    sb_pat =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat, .text = url_prefix);
    if (n == 0 || url_prefix[n - 1] != '*')
    {
        sb_pat = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat,
                            .text = "*"); // not already a wildcard: append one
    }
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = pat, .cap = sizeof(pat), .at = sb_pat) == 0)
    {
        return; // prefix + wildcard does not fit: register nothing
    }

    fill_route_base(r, pat);
    r->type = ROUTE_STATIC;
    r->method = HTTP_GET;
    MntV.args.backend = file_sys;
    MntV.args.root = fs_root;
    Mnt.point_add(work); // a null backend is legal: it uses the current mount
    r->mnt_id = MntV.u8;
}

// Answer the static request in FileServingV. @p plain has room for MAX_PATH_LEN characters, and it takes the path
// without its escapes.
static void serve_static_plain(uint8_t *work, char *plain)
{
    uint8_t slot_id = FileServingV.serve_static_request_args.slot_id;
    const HttpReq *req = FileServingV.serve_static_request_args.req;
    const HttpRoute *r = FileServingV.serve_static_request_args.r;

    // No null-check on the backend, because the code gets to storage by layer, through the accessor. Thus a null names
    // a preference, and never the path. serve_static() documents a null backend as legal, with the sense "the current
    // mount". A 404 on it refuses every request of a caller that names no backend. That caller has no way to choose
    // one.

    // Request path after the mount prefix (the route path minus its last '*'). The code never gets to plen == 0.
    // serve_static() always stores at least "*", because it appends the wildcard when the prefix has none. Thus the
    // pattern is never empty.
    size_t plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->path, .cap = MAX_PATH_LEN);
    if (plen > 0 && r->path[plen - 1] == '*')
    {
        plen--;
    }
    const char *sub = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = req->path, .cap = MAX_PATH_LEN) >= plen)
                          ? req->path + plen
                          : "";

    // A browser sends the escape of each octet that a URL cannot have, such as a space (RFC 3986 sec 2.1).
    HexV.io.text = sub;
    // Explicit cast narrows the length, which MAX_PATH_LEN bounds
    HexV.io.n = (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sub, .cap = MAX_PATH_LEN);
    HexV.io.out = plain;
    HexV.io.cap = MAX_PATH_LEN;
    Hex.uri_decode(work);
    if (HexV.i32 < 0)
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }
    sub = plain;

    // Reject path traversal before the first filesystem call.
    if (EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = sub, .cap = MAX_PATH_LEN, .other = "..",
                   .other_cap = sizeof(".."), .ci = EMBED_FALSE))
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }

    MntV.args.id = r->mnt_id;
    Mnt.root_of(work);
    const char *root = MntV.text;
    size_t rlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = root, .cap = MAX_PATH_LEN);
    embed_bool root_slash = (rlen > 0 && root[rlen - 1] == '/');
    if (root_slash && sub[0] == '/') // avoid a doubled separator
    {
        sub++;
    }
    embed_bool sub_slash = (sub[0] == '/');
    const char *sep = (root_slash || sub_slash) ? "" : "/";

    // Directory or bare-prefix request → index.html.
    size_t slen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sub, .cap = MAX_PATH_LEN);
    embed_bool dir = (slen == 0) || (sub[slen - 1] == '/');

    // The code refuses a path that does not fit, and does not truncate it. A clipped path names a different file. To
    // serve a file that the caller never asked for is worse than a 404.
    char fs_path[256];
    size_t sb_path = 0;
    sb_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = fs_path, .cap = sizeof(fs_path), .at = sb_path,
                         .text = root);
    sb_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = fs_path, .cap = sizeof(fs_path), .at = sb_path,
                         .text = sep);
    sb_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = fs_path, .cap = sizeof(fs_path), .at = sb_path,
                         .text = sub);
    if (dir)
    {
        sb_path = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = fs_path, .cap = sizeof(fs_path), .at = sb_path,
                             .text = "index.html", .text_len = sizeof("index.html") - 1u);
    }
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = fs_path, .cap = sizeof(fs_path), .at = sb_path) == 0)
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }

    const char *ctype = mime_type(fs_path);
    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    embed_bool head = HttpV.ok;

    // Pre-compressed variant: serve <path>.gz if the client accepts gzip and it
    // exists. Content-Type stays that of the original (uncompressed) resource.
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Accept-Encoding");
    const char *ae = http_parser_text;
    if (ae && EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = ae, .cap = MAX_VAL_LEN, .other = "gzip",
                         .other_cap = sizeof("gzip"), .ci = EMBED_FALSE))
    {
        char gz[260];
        size_t sb_gz = 0;
        sb_gz =
            EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = gz, .cap = sizeof(gz), .at = sb_gz, .text = fs_path);
        sb_gz = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = gz, .cap = sizeof(gz), .at = sb_gz, .text = ".gz");
        int gn = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = gz, .cap = sizeof(gz), .at = sb_gz);
        // Neither length half can fail, because fs_path is a 256-byte buffer. Thus gn is at most 258, and always under
        // the 260 of gz. Both stay, because the two buffer sizes are independent constants. The exclusion is per-line.
        // Thus it also drops the exists() halves, and the gzip tests cover those both ways.
        Fs.path.root = file_root(work);
        Fs.path.dir = gz;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        if (gn > 0 && gn < (int)sizeof(gz) && Fs.ok)
        {
            MntV.args.id = r->mnt_id;
            Mnt.point_of(work);
            FileServingV.serve_file_internal_args.slot_id = slot_id;
            FileServingV.serve_file_internal_args.head = head;
            FileServingV.serve_file_internal_args.file_sys = MntV.backend;
            FileServingV.serve_file_internal_args.fs_path = gz;
            FileServingV.serve_file_internal_args.content_type = ctype;
            FileServingV.serve_file_internal_args.content_encoding = "gzip";
            protocore_file_serving_serve_file_internal(work);
            return;
        }
    }

    MntV.args.id = r->mnt_id;
    Mnt.point_of(work);
    FileServingV.serve_file_internal_args.slot_id = slot_id;
    FileServingV.serve_file_internal_args.head = head;
    FileServingV.serve_file_internal_args.file_sys = MntV.backend;
    FileServingV.serve_file_internal_args.fs_path = fs_path;
    FileServingV.serve_file_internal_args.content_type = ctype;
    FileServingV.serve_file_internal_args.content_encoding = NULL;
    protocore_file_serving_serve_file_internal(work);
}

void protocore_file_serving_serve_static_request(uint8_t *work)
{
    char *const plain = (char *)protocore_plain_guard()->temporary_buf_alloc(MAX_PATH_LEN, protocore_plain_owner());
    if (plain == NULL)
    {
        send_text(FileServingV.serve_static_request_args.slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN,
                  "Service Unavailable");
        return;
    }
    serve_static_plain(work, plain);
    protocore_plain_guard()->buf_release(plain, protocore_plain_owner());
}
/** @brief The operands and the outcome. */
FileServingVars FileServingV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_FILE_SERVING
