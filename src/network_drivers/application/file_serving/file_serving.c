// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
EMBED_STATIC_ASSERT(
    FILE_SERVING_OFF_CTX + EMBED_SIZEOF(FileCtx) <= PROTOCORE_FILE_SERVING_BORROW,
    "PROTOCORE_FILE_SERVING_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    FILE_SERVING_OFF_CTX % EMBED_ALIGNOF(FileCtx) == 0,
    "FILE_SERVING_OFF_CTX is not a multiple of alignof(FileCtx) - FILE_SERVING_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define FILE_SERVING_CTX(w)                                                                                            \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const FileCtx *)(const void *)((w) + FILE_SERVING_OFF_CTX),                                 \
        default: (FileCtx *)(void *)((w) + FILE_SERVING_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_FILE_SERVING_BORROW persistent bytes
} FileServingOwnCtx;
static FileServingOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(file_serving_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_FILE_SERVING_BORROW));
LocusCarcerum(file_serving_span_site, MMGR_MINIMUM_SECURITY(file_serving_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_file_serving_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&file_serving_span_site.file_serving_span_cells,
                                                                PROTOCORE_FILE_SERVING_BORROW);
        // A borrow arrives zeroed, and these do not start at zero.
        FILE_SERVING_CTX(s_own.borrow)->root = -1;
    }
    return s_own.borrow;
}

// The root of the file service: the whole mount. A static route carries its own subtree as a request-path piece (the
// mount point that mnt_id names). Thus the subtree is part of the request, and not part of the root. Thus one bound
// root serves every static mount that the application registers. It does not spend a root table entry on each
// serve_static() call.
//
// Bound on first use, because the file service has no begin(). A caller can register a route before or after the mount
// setup, and can call serve_file() with no serve_static(). A new bind of a name already bound gives back the same
// handle. Thus this settles after the first call.
static int file_root(embed_u8 *work, const protocore_mnt_backend *backend)
{
    // The mounted store has the root of this file also where the caller names it. Another store has a root of its own.
    Mnt.active(work);
    if (backend != EMBED_NULL && backend != MntV.backend)
    {
        Fs.mount = "/";
        Fs.backend = backend;
        Fs.begin(protocore_filesystem_span());
        return Fs.i32;
    }
    if (FILE_SERVING_CTX(work)->root < 0)
    {
        Fs.mount = "/";
        Fs.begin(protocore_filesystem_span());
        FILE_SERVING_CTX(work)->root = Fs.i32;
    }
    return FILE_SERVING_CTX(work)->root;
}

// The longest entity-tag of a file and its terminator: two quotes, the size and the time in 16 hexadecimal digits each,
// one '-' between them, and "-gz".
#define FILE_ETAG_MAX 40u

// What the head of an answer tells of a file. A line with an empty text does not go out.
typedef struct
{
    int status;                   ///< 200, 206, 304 or 416
    embed_word file_size;         ///< the length of the whole file
    embed_word body_len;          ///< the length of the body, which the Content-Length gives
    embed_word range_start;       ///< the first octet of a 206
    embed_word range_end;         ///< the last octet of a 206
    const char *content_type;     ///< the media type
    const char *content_encoding; ///< the content coding, or EMBED_NULL
    const char *etag;             ///< the entity-tag with its quotes, or ""
    const char *date;             ///< the time of change as an IMF-fixdate, or ""
    embed_bool negotiated;        ///< the Accept-Encoding of a request selects between the forms of this file
} FileHead;

// The texts of one answer. A cell of the pool has them until the answer is out.
typedef struct
{
    char etag[FILE_ETAG_MAX];           ///< the entity-tag of the file
    char date[PROTOCORE_HTTP_DATE_MAX]; ///< its time of change
    char lines[RESP_HDR_BUF_SIZE];      ///< the head of the answer
} FileTexts;
EMBED_STATIC_ASSERT(MAX_PATH_LEN + EMBED_SIZEOF(FileTexts) + (2u * PROTOCORE_CELL_COST) <= PROTOCORE_PLAIN_WORK_FILE,
                    "PROTOCORE_PLAIN_WORK_FILE must cover the path and the texts of an answer");

// The entries that this file calls before their definitions.
void protocore_file_serving_file_send_pump(const embed_u8 *work);
void protocore_file_serving_http_rfc1123(const embed_u8 *work);
void protocore_file_serving_serve_file_internal(embed_u8 *work);

void protocore_file_serving_holds_slot(const embed_u8 *work)
{
    (void)work;
    embed_u8 slot = FileServingV.holds_slot_args.slot;

    FileServingV.ok = file_send[slot].active;
}

// HTTP-date helpers (shared by file serving's Last-Modified / If-Modified-Since and
// WebDAV's getlastmodified / creationdate). WEBDAV requires FILE_SERVING. Thus this is
// the single home for both. Format an epoch as an RFC 1123 GMT date; leaves @p out
// empty when the timestamp is zero/unavailable.
void protocore_file_serving_http_rfc1123(const embed_u8 *work)
{
    (void)work;
    embed_i64 epoch = FileServingV.http_rfc1123_args.epoch;
    char *out = FileServingV.http_rfc1123_args.out;
    embed_word cap = FileServingV.http_rfc1123_args.cap;

    out[0] = '\0';
    if (epoch <= 0)
    {
        return;
    }
    // HttpDate writes the IMF-fixdate of RFC 9110 sec 5.6.7, and it writes nothing when the date does not fit.
    HttpDateV.args.epoch = epoch;
    HttpDateV.args.out = out;
    // Explicit cast narrows the room of the caller, which an HTTP date never reaches past 32 bits
    HttpDateV.args.out_cap = (embed_u32)cap;
    HttpDate.format(work);
}

#if PROTOCORE_ENABLE_ETAG
// True when a file with the time of change @p mtime is not newer than the If-Modified-Since date @p ims. Then a
// conditional GET answers 304 (RFC 9110 sec 13.1.3). A file with no time, no date, and a text that is no date give
// false, and the whole file goes out.
static embed_bool http_not_modified_since(const embed_u8 *work, embed_i64 mtime, const char *ims)
{
    if (mtime <= 0 || ims == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    HttpDateV.parse_args.text = ims;
    HttpDateV.parse_args.text_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ims, .cap = MAX_VAL_LEN);
    HttpDate.parse(work);
    return HttpDateV.epoch >= mtime;
}

// RFC 9110 13.1.2: If-None-Match comparison. Supports three forms. "*" matches each current representation. A
// comma-separated list of entity-tags. A weak comparison: an inbound W/"x" matches our strong "x". @p etag is our tag,
// with its quotes.
static embed_bool inm_matches(const char *inm, const char *etag)
{
    // The HTTP/1.x byte parser removes the OWS at the start. A semantic ingress (HTTP/2 / HTTP/3) does NOT, because it
    // gives HPACK/QPACK-decoded values as they are. Thus a `if-none-match: <SP>"abc"` gets here with its whitespace.
    const embed_word whole = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = inm, .cap = MAX_VAL_LEN);
    embed_word at = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = inm, .cap = whole, .other = " \t", .other_cap = 3u);
    if (inm[at] == '*')
    {
        return EMBED_TRUE; // "*" matches the current representation
    }
    const embed_word etlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = etag, .cap = FILE_ETAG_MAX);
    while (at < whole)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = inm + at, .cap = whole - at, .other = " \t,",
                         .other_cap = 4u);
        if (at + 1u < whole && inm[at] == 'W' && inm[at + 1u] == '/') // weak validator: ignore the W/ prefix
        {
            at += 2u;
        }
        // An opaque-tag can have a comma in it (RFC 9110 sec 8.8.3). Thus a tag ends at its quote, and not at a comma.
        if (at < whole && inm[at] == '"')
        {
            const embed_word text = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = inm + at + 1u,
                                               .cap = whole - at - 1u, .other = "\"", .other_cap = 2u);
            const embed_bool closed = (embed_bool)(at + 1u + text < whole);
            const embed_word tag = text + (closed ? 2u : 1u);
            if (closed && tag == etlen &&
                EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = inm + at, .other = etag, .cap = etlen,
                           .ci = EMBED_FALSE) == etlen)
            {
                return EMBED_TRUE;
            }
            at += tag;
        }
        at += EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = inm + at, .cap = whole - at, .other = ",",
                         .other_cap = 2u);
    }
    return EMBED_FALSE;
}

// Write the entity-tag of a file into @p etag: its size, its time and its version. RFC 9110 sec 8.8.3.3: the coded form
// of a file has a tag of its own.
static void etag_write(const protocore_mnt_stat *st, embed_bool coded, char *etag)
{
    embed_word at =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag, .cap = FILE_ETAG_MAX, .at = 0u, .text = "\"");
    for (embed_u32 part = 0u; part < 3u; part++)
    {
        const embed_u64 value = part == 0u ? st->size : (part == 1u ? st->mtime : st->version);
        at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag, .cap = FILE_ETAG_MAX, .at = at,
                        .text = part == 0u ? "" : "-");
        at = EMBED_CALL(verba_numerus.hex, VerbaNumerusCfg, .out = etag, .cap = FILE_ETAG_MAX, .at = at, .val = value,
                        .min = 1);
    }
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = etag, .cap = FILE_ETAG_MAX, .at = at,
                    .text = coded ? "-gz\"" : "\"");
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = etag, .cap = FILE_ETAG_MAX, .at = at);
}
#endif // PROTOCORE_ENABLE_ETAG

#if PROTOCORE_ENABLE_RANGE
// RFC 9110 sec 13.1.5: a Range is for the form of the file that its If-Range names. For another form the whole file
// goes out, because a part of it does not go with the parts that the client has. The compare is strong, thus a weak tag
// is no match. A file with no date has no validator that changes with each change of the file.
static embed_bool range_is_for_this_file(const char *if_range, const FileHead *head)
{
    if (if_range == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    if (head->date[0] == '\0')
    {
        return EMBED_FALSE;
    }
    return EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = if_range, .other = head->etag, .cap = FILE_ETAG_MAX,
                      .ci = EMBED_FALSE) ||
           EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = if_range, .other = head->date, .cap = PROTOCORE_HTTP_DATE_MAX,
                      .ci = EMBED_FALSE);
}
#endif // PROTOCORE_ENABLE_RANGE

// Append @p text to the head at @p out, which has RESP_HDR_BUF_SIZE octets.
static embed_word head_put(char *out, embed_word at, const char *text)
{
    return EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = RESP_HDR_BUF_SIZE, .at = at, .text = text);
}

// Append the decimal digits of @p value to the head at @p out.
static embed_word head_number(char *out, embed_word at, embed_word value)
{
    // Explicit cast widens the size of a file, which a store keeps below 2^63
    return EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = out, .cap = RESP_HDR_BUF_SIZE, .at = at,
                      .sval = (embed_i64)value);
}

// Append one line, "name: value", to the head at @p out. An empty value gives no line.
static embed_word head_line(char *out, embed_word at, const char *name, const char *value)
{
    if (value[0] == '\0')
    {
        return at;
    }
    return head_put(out, head_put(out, head_put(out, head_put(out, at, name), ": "), value), "\r\n");
}

// Write the head @p head to the RESP_HDR_BUF_SIZE octets at @p out. @p connection is its Connection line. The result is
// the length, or 0 when the head does not fit.
static int file_head_build(char *out, embed_u8 slot_id, const FileHead *head, const char *connection)
{
    HttpV.code = head->status;
    Http.status_text(protocore_http_span());
    embed_word at = head_put(out, 0u, "HTTP/1.1 ");
    // Explicit cast widens a status, which has three digits
    at = head_number(out, at, (embed_word)head->status);
    at = head_put(out, at, " ");
    at = head_put(out, at, HttpV.text);
    at = head_put(out, at, "\r\n");
    if (head->status == 416)
    {
        // RFC 9110 sec 15.5.17: the answer gives the length of the whole file
        at = head_put(out, at, "Content-Range: bytes */");
        at = head_number(out, at, head->file_size);
        at = head_put(out, at, "\r\nContent-Length: 0\r\n");
    }
    else
    {
        // RFC 9110 sec 15.4.5: a 304 has the validators, the Cache-Control and the Vary of the 200
        at = head_line(out, at, "ETag", head->etag);
        at = head_line(out, at, "Last-Modified", head->date);
        at = head_put(out, at, protocore_resp_cache_control());
        at = head_line(out, at, "Vary", head->negotiated ? "Accept-Encoding" : "");
    }
    if (head->status == 200 || head->status == 206)
    {
        at = head_line(out, at, "Content-Type", head->content_type);
        at = head_line(out, at, "Content-Encoding", head->content_encoding != EMBED_NULL ? head->content_encoding : "");
        at = head_put(out, at, "Content-Length: ");
        at = head_number(out, at, head->body_len);
        at = head_put(out, at, "\r\n");
#if PROTOCORE_ENABLE_RANGE
        at = head_line(out, at, "Accept-Ranges", "bytes");
#endif
    }
    if (head->status == 206)
    {
        at = head_put(out, at, "Content-Range: bytes ");
        at = head_number(out, at, head->range_start);
        at = head_put(out, at, "-");
        at = head_number(out, at, head->range_end);
        at = head_put(out, at, "/");
        at = head_number(out, at, head->file_size);
        at = head_put(out, at, "\r\n");
    }
    // Explicit cast keeps the length, which RESP_HDR_BUF_SIZE bounds
    const int lines =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = RESP_HDR_BUF_SIZE, .at = at);
    return proto_append_resp_trailer(out, RESP_HDR_BUF_SIZE, lines, slot_id, connection);
}

// Write the head @p head to the RESP_HDR_BUF_SIZE octets at @p text and send it. No body follows when @p last is true,
// and then the send has a flush. False when it does not go out. The connection
// then closes, because the client cannot read a body with no head in front of it.
static embed_bool file_head_send(char *text, embed_u8 slot_id, const FileHead *head, const char *connection,
                                 embed_bool last)
{
    const int length = file_head_build(text, slot_id, head, connection);
    if (length == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return EMBED_FALSE;
    }
    if (!protocore_resp_head(slot_id, text, (embed_word)length, last)) // explicit cast: the length is positive
    {
        protocore_resp_end(slot_id, head->status, 0, EMBED_FALSE, /*pre_flushed=*/EMBED_TRUE);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Answer with the file in FileServingV. @p texts is the cell of the answer.
static void file_answer(embed_u8 *work, FileTexts *texts)
{
    const embed_u8 slot_id = FileServingV.serve_file_internal_args.slot_id;
    const embed_bool head_only = FileServingV.serve_file_internal_args.head;
    const char *const fs_path = FileServingV.serve_file_internal_args.fs_path;
    FileHead head = {.status = 200,
                     .content_type = FileServingV.serve_file_internal_args.content_type,
                     .content_encoding = FileServingV.serve_file_internal_args.content_encoding,
                     .etag = "",
                     .date = "",
                     .negotiated = FileServingV.serve_file_internal_args.negotiated};

    if (!protocore_resp_open(slot_id))
    {
        return;
    }
    const int root = file_root(work, FileServingV.serve_file_internal_args.file_sys);

    // The size and the time of change are two fields of one directory record. Thus one stat reads both.
    protocore_mnt_stat st;
    Fs.path.root = root;
    Fs.path.dir = fs_path;
    Fs.path.name = "";
    Fs.io.stat = &st;
    Fs.stat(protocore_filesystem_span());
    int fh = -1;
    if (Fs.ok)
    {
        Fs.path.root = root;
        Fs.path.dir = fs_path;
        Fs.path.name = "";
        Fs.io.mode = PROTOCORE_MNT_READ;
        Fs.open(protocore_filesystem_span());
        fh = Fs.i32;
    }
    if (fh < 0)
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }
    // Explicit cast keeps the size, which the address space of the board bounds
    head.file_size = (embed_word)st.size;
    head.body_len = head.file_size;
    embed_word body_off = 0u; // the place in the file where the body starts

    embed_bool keep = EMBED_FALSE;
    const char *const connection = protocore_resp_conn_hdr(slot_id, &keep);

#if PROTOCORE_ENABLE_ETAG
    char *const etag = texts->etag;
    etag_write(&st, (embed_bool)(head.content_encoding != EMBED_NULL), etag);
    head.etag = etag;

    FileServingV.http_rfc1123_args.epoch = st.mtime;
    FileServingV.http_rfc1123_args.out = texts->date;
    FileServingV.http_rfc1123_args.cap = EMBED_SIZEOF(texts->date);
    protocore_file_serving_http_rfc1123(work);
    head.date = texts->date;

    // RFC 9110 sec 13.2.2: the If-Modified-Since counts only for a request with no If-None-Match
    const char *const inm = HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot_id], "If-None-Match");
    const char *const ims =
        HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot_id], "If-Modified-Since");
    if (inm != EMBED_NULL ? inm_matches(inm, etag) : http_not_modified_since(work, st.mtime, ims))
    {
        head.status = 304;
        head.body_len = 0u;
    }
#endif

#if PROTOCORE_ENABLE_RANGE
    // RFC 9110 sec 14.2: a Range counts for a GET only, and after the conditions of the request
    const char *const range = HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot_id], "Range");
    if (range != EMBED_NULL && head.status == 200 && !head_only &&
        range_is_for_this_file(HttpParser.get_header(protocore_http_parser_span(), &http_pool[slot_id], "If-Range"),
                               &head))
    {
        const int found =
            HttpRange.http_parse_byte_range(work, range, head.file_size, &head.range_start, &head.range_end);
        if (found < 0)
        {
            head.status = 416;
            head.body_len = 0u;
        }
        else if (found > 0)
        {
            // A store that cannot seek serves the whole file. RFC 9110 sec 14.2 lets a server ignore a Range.
            Fs.io.handle = fh;
            Fs.io.off = (embed_u64)head.range_start;
            Fs.seek(protocore_filesystem_span());
            if (Fs.ok)
            {
                head.status = 206;
                head.body_len = head.range_end - head.range_start + 1u;
                body_off = head.range_start;
            }
        }
    }
#endif

    const embed_bool last = head_only ? EMBED_TRUE : (embed_bool)(head.body_len == 0u);
    const embed_bool sent = file_head_send(texts->lines, slot_id, &head, connection, last);
    if (!sent || last)
    {
        Fs.io.handle = fh;
        Fs.close(protocore_filesystem_span());
        if (sent) // a refused head ended the answer
        {
            protocore_resp_end(slot_id, head.status, 0, keep, /*pre_flushed=*/EMBED_TRUE);
        }
        return;
    }

    // The pump sends as much of the body as the send storage takes, and goes on in later loops. Thus a file larger than
    // that storage goes out whole. The pump owns the file, and it ends the answer.
    FileSend *const transfer = &file_send[slot_id];
    transfer->fh = fh;
    transfer->off = body_off;
    transfer->remaining = head.body_len;
    transfer->status = head.status;
    // Explicit cast gives the access log the length, which it writes as an int
    transfer->total = (int)head.body_len;
    transfer->keep = keep;
    transfer->active = EMBED_TRUE;
    FileServingV.file_send_pump_args.slot_id = slot_id;
    protocore_file_serving_file_send_pump(work);
}

void protocore_file_serving_serve_file_internal(embed_u8 *work)
{
    // Explicit cast gives the cell its type. The pool aligns each cell for every type.
    FileTexts *const texts =
        (FileTexts *)protocore_plain_guard()->temporary_buf_alloc(EMBED_SIZEOF(FileTexts), protocore_plain_owner());
    if (texts == EMBED_NULL)
    {
        send_text(FileServingV.serve_file_internal_args.slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN, "Service Unavailable");
        return;
    }
    file_answer(work, texts);
    protocore_plain_guard()->buf_release(texts, protocore_plain_owner());
}

// Page out a pending file response across worker loops: send up to ConnPool.sndbuf() bytes now, and return. The sent
// callback wakes the next loop, and it continues until the whole body is in the queue. Then finish the response.
// Bounded per loop, never truncates, and never blocks the worker.
void protocore_file_serving_file_send_pump(const embed_u8 *work)
{
    (void)work;
    embed_u8 slot_id = FileServingV.file_send_pump_args.slot_id;

    FileSend *s = &file_send[slot_id];
    if (!s->active)
    {
        return;
    }

    embed_u8 chunk[FILE_CHUNK_SIZE];
    while (s->remaining > 0)
    {
        embed_word avail = 0u;
        if (!protocore_resp_room(slot_id, &avail))
        {
            // The connection or the stream went away during the transfer.
            s->keep = EMBED_FALSE;
            s->remaining = 0;
            continue; // nothing remains, and the loop ends
        }
        if (avail == 0)
        {
            protocore_resp_push(slot_id); // send out the queued bytes; continue on a later loop
            return;
        }
        embed_word want = s->remaining < EMBED_SIZEOF(chunk) ? s->remaining : EMBED_SIZEOF(chunk);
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
            // The body is shorter than its Content-Length. Only the close of the connection tells the client that the
            // answer has its end here (RFC 9112 sec 6.3).
            s->keep = EMBED_FALSE;
            s->remaining = 0;
            continue; // nothing remains, and the loop ends
        }
        const embed_word part = (embed_word)n; // explicit cast: the count is positive
        if (!protocore_resp_body(slot_id, chunk, part, (embed_bool)(part == s->remaining)))
        {
            // The next loop reads these octets again. A store that cannot seek gives other octets. Thus the answer
            // ends here, and the close of the connection tells the client.
            Fs.io.handle = s->fh;
            Fs.io.off = s->off;
            Fs.seek(protocore_filesystem_span());
            if (!Fs.ok)
            {
                s->keep = EMBED_FALSE;
                s->remaining = 0;
                continue; // nothing remains, and the loop ends
            }
            protocore_resp_push(slot_id);
            return;
        }
        s->off += part;
        s->remaining -= part;
    }

    // Whole body queued: finish the response (flush, keep-alive/close, log, reset).
    Fs.io.handle = s->fh;
    Fs.close(protocore_filesystem_span());
    s->active = EMBED_FALSE;
    protocore_resp_end(slot_id, s->status, s->total, s->keep, /*pre_flushed=*/EMBED_FALSE);
}

void protocore_file_serving_serve_file(embed_u8 *work)
{
    embed_u8 slot_id = FileServingV.serve_file_args.slot_id;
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
    FileServingV.serve_file_internal_args.content_encoding = EMBED_NULL;
    FileServingV.serve_file_internal_args.negotiated = EMBED_FALSE;
    protocore_file_serving_serve_file_internal(work);
}

void protocore_file_serving_serve_static(const embed_u8 *work)
{
    (void)work;
    const char *url_prefix = FileServingV.serve_static_args.url_prefix;
    const protocore_mnt_backend *file_sys = FileServingV.serve_static_args.file_sys;
    const char *fs_root = FileServingV.serve_static_args.fs_root;

    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == EMBED_NULL)
    {
        return;
    }
    // Store the pattern as a wildcard so Http.path_matches() does a prefix match.
    //
    // The code builds the pattern BEFORE it takes a route entry, because a prefix that does not fit must not register.
    // A truncation of an over-long prefix drops the '*'. That turns a subtree mount into an exact-match route, for a
    // path that the caller never named. A route that serves the wrong resource is worse than no route.
    char pat[MAX_PATH_LEN];
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = url_prefix, .cap = MAX_PATH_LEN);
    embed_word sb_pat = 0;
    sb_pat = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = EMBED_SIZEOF(pat), .at = sb_pat,
                        .text = url_prefix);
    if (n == 0 || url_prefix[n - 1] != '*')
    {
        sb_pat = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = pat, .cap = EMBED_SIZEOF(pat), .at = sb_pat,
                            .text = "*"); // not already a wildcard: append one
    }
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = pat, .cap = EMBED_SIZEOF(pat), .at = sb_pat) == 0)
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

// True when the item of @p item_len octets at @p item has the weight 0. RFC 9110 sec 12.4.2: that weight means "not
// acceptable", and it can have three zeros behind its point.
static embed_bool weight_is_zero(const char *item, embed_word item_len)
{
    const char *const weight = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = item, .cap = item_len,
                                          .other = "q=", .other_cap = EMBED_SIZEOF("q="), .ci = EMBED_TRUE);
    if (weight == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const char *const value = weight + 2u;
    // Explicit cast widens a distance inside the item, which is not negative
    const embed_word room = item_len - (embed_word)(value - item);
    const embed_word zeros = EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = value, .cap = room, .other = "0.");
    return zeros != 0u &&
           zeros == EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = value, .cap = room, .other = " \t");
}

// True when the @p name_len octets at @p name are the content coding @p coding, in any case.
static embed_bool coding_is(const char *name, embed_word name_len, const char *coding, embed_word coding_len)
{
    return name_len == coding_len && EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = name, .other = coding,
                                                .cap = coding_len, .ci = EMBED_TRUE) == coding_len;
}

// True when the Accept-Encoding @p field takes gzip (RFC 9110 sec 12.5.3). The name x-gzip is another name of gzip
// (sec 8.4.1.3). A star in the field stands for each coding that the field does not name.
static embed_bool gzip_accepted(const char *field)
{
    if (field == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const embed_word length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = field, .cap = MAX_VAL_LEN);
    embed_bool other = EMBED_FALSE;
    embed_word at = 0u;
    while (at < length)
    {
        at += EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = field + at, .cap = length - at, .other = " \t,");
        const char *const item = field + at;
        const embed_word item_len =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = item, .cap = length - at, .other = ",");
        const embed_word name_len =
            EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = item, .cap = item_len, .other = "; \t");
        if (coding_is(item, name_len, "gzip", 4u) || coding_is(item, name_len, "x-gzip", 6u))
        {
            return !weight_is_zero(item, item_len);
        }
        if (coding_is(item, name_len, "*", 1u))
        {
            other = (embed_bool)!weight_is_zero(item, item_len);
        }
        at += item_len;
    }
    return other;
}

// Answer the static request in FileServingV. @p plain has room for MAX_PATH_LEN characters, and it takes the path
// without its escapes.
static void serve_static_plain(embed_u8 *work, char *plain)
{
    embed_u8 slot_id = FileServingV.serve_static_request_args.slot_id;
    const HttpReq *req = FileServingV.serve_static_request_args.req;
    const HttpRoute *r = FileServingV.serve_static_request_args.r;

    // No null-check on the backend, because the code gets to storage by layer, through the accessor. Thus a null names
    // a preference, and never the path. serve_static() documents a null backend as legal, with the sense "the current
    // mount". A 404 on it refuses every request of a caller that names no backend. That caller has no way to choose
    // one.

    // The path of the request behind the mount prefix. The prefix is the pattern with no '*', and serve_static() ends
    // each pattern with one. Thus the pattern has one octet or more.
    const embed_word plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = r->path, .cap = MAX_PATH_LEN) - 1u;
    const char *sub = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = req->path, .cap = MAX_PATH_LEN) >= plen)
                          ? req->path + plen
                          : "";

    // A browser sends the escape of each octet that a URL cannot have, such as a space (RFC 3986 sec 2.1).
    HexV.io.text = sub;
    // Explicit cast narrows the length, which MAX_PATH_LEN bounds
    HexV.io.n = (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sub, .cap = MAX_PATH_LEN);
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
                   .other_cap = EMBED_SIZEOF(".."), .ci = EMBED_FALSE))
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }

    MntV.args.id = r->mnt_id;
    Mnt.root_of(work);
    const char *root = MntV.text;
    embed_word rlen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = root, .cap = MAX_PATH_LEN);
    embed_bool root_slash = (rlen > 0 && root[rlen - 1] == '/');
    if (root_slash && sub[0] == '/') // avoid a doubled separator
    {
        sub++;
    }
    embed_bool sub_slash = (sub[0] == '/');
    const char *sep = (root_slash || sub_slash) ? "" : "/";

    // Directory or bare-prefix request → index.html.
    embed_word slen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = sub, .cap = MAX_PATH_LEN);
    embed_bool dir = (slen == 0) || (sub[slen - 1] == '/');

    // The code refuses a path that does not fit, and does not truncate it. A clipped path names a different file. To
    // serve a file that the caller never asked for is worse than a 404.
    char fs_path[256];
    embed_word sb_path = 0;
    sb_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = fs_path, .cap = EMBED_SIZEOF(fs_path), .at = sb_path,
                         .text = root);
    sb_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = fs_path, .cap = EMBED_SIZEOF(fs_path), .at = sb_path,
                         .text = sep);
    sb_path = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = fs_path, .cap = EMBED_SIZEOF(fs_path), .at = sb_path,
                         .text = sub);
    if (dir)
    {
        sb_path = EMBED_CALL(verba_textus.put_n, VerbaTextusCfg, .out = fs_path, .cap = EMBED_SIZEOF(fs_path),
                             .at = sb_path, .text = "index.html", .text_len = EMBED_SIZEOF("index.html") - 1u);
    }
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = fs_path, .cap = EMBED_SIZEOF(fs_path), .at = sb_path) == 0)
    {
        send_text(slot_id, 404, PROTOCORE_MIME_TEXT_PLAIN, "Not Found");
        return;
    }

    const char *ctype = mime_type(fs_path);
    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    embed_bool head = HttpV.ok;

    MntV.args.id = r->mnt_id;
    Mnt.point_of(work);
    FileServingV.serve_file_internal_args.slot_id = slot_id;
    FileServingV.serve_file_internal_args.head = head;
    FileServingV.serve_file_internal_args.file_sys = MntV.backend;
    FileServingV.serve_file_internal_args.fs_path = fs_path;
    FileServingV.serve_file_internal_args.content_type = ctype;
    FileServingV.serve_file_internal_args.content_encoding = EMBED_NULL;
    // RFC 9110 sec 12.5.5: the Vary goes on each form of the file. A cache that has one form then asks for the other.
    FileServingV.serve_file_internal_args.negotiated = EMBED_TRUE;

    // The store can have <path>.gz, the file in the gzip coding. The Content-Type stays that of the file itself.
    char gz[EMBED_SIZEOF(fs_path) + EMBED_SIZEOF(".gz") - 1u];
    if (gzip_accepted(HttpParser.get_header(protocore_http_parser_span(), req, "Accept-Encoding")))
    {
        // The bound of gz is the bound of fs_path and the suffix. Thus each path fits.
        embed_word sb_gz = 0;
        sb_gz = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = gz, .cap = EMBED_SIZEOF(gz), .at = sb_gz,
                           .text = fs_path);
        sb_gz = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = gz, .cap = EMBED_SIZEOF(gz), .at = sb_gz,
                           .text = ".gz");
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = gz, .cap = EMBED_SIZEOF(gz), .at = sb_gz);
        Fs.path.root = file_root(work, FileServingV.serve_file_internal_args.file_sys);
        Fs.path.dir = gz;
        Fs.path.name = "";
        Fs.exists(protocore_filesystem_span());
        if (Fs.ok)
        {
            FileServingV.serve_file_internal_args.fs_path = gz;
            FileServingV.serve_file_internal_args.content_encoding = "gzip";
        }
    }
    protocore_file_serving_serve_file_internal(work);
}

void protocore_file_serving_serve_static_request(embed_u8 *work)
{
    char *const plain = (char *)protocore_plain_guard()->temporary_buf_alloc(MAX_PATH_LEN, protocore_plain_owner());
    if (plain == EMBED_NULL)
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
