// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file upload_service.c
 * @brief Streaming file upload: POST body -> Arduino FS file (PROTOCORE_ENABLE_UPLOAD).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_UPLOAD

#include "cellularum_laboro/cellularum_laboro.h"
#include "numeros_scribo/numeros_scribo.h" // the one frame engine
#include "server/core/worker/worker.h"     // The persistent end that holds the state of this module.
#include "upload_service.h"

#include "network_drivers/presentation/http/http_parser/http_parser.h"
#include "protocore.h"
#include "server/storage/mnt/mnt.h" // the storage seam: protocore_mnt_active()
#include "shared/mime/mime.h"

static const mmgr_field UPLOAD_OK[] = {{MMGR_FK_LIT, 0, 3, "OK "}, MMGR_U32, {MMGR_FK_LIT, 0, 6, " bytes"}, MMGR_END};

// All upload-service state, owned by one instance (internal linkage): the server handle, the
// route path, the destination filesystem + path, and the per-upload file/flags/counter. The device has one
// destination file. Thus one request owns it, and the octets of each other request never get to it.
typedef struct
{
    const char *path;
    const char *dest;
    const HttpReq *writer;            ///< the request whose octets go into the file, or EMBED_NULL
    const protocore_mnt_backend *mnt; ///< the store of the open file, or EMBED_NULL with no open file
    int handle;                       ///< Open destination handle from the store
    embed_bool error;                 ///< the open or a write failed for this request
    embed_word written;               ///< Bytes written so far / in the last upload.
} UploadCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define UPLOAD_SERVICE_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    UPLOAD_SERVICE_OFF_CTX + EMBED_SIZEOF(UploadCtx) <= PROTOCORE_UPLOAD_SERVICE_BORROW,
    "PROTOCORE_UPLOAD_SERVICE_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    UPLOAD_SERVICE_OFF_CTX % EMBED_ALIGNOF(UploadCtx) == 0,
    "UPLOAD_SERVICE_OFF_CTX is not a multiple of alignof(UploadCtx) - UPLOAD_SERVICE_CTX() would return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define UPLOAD_SERVICE_CTX(w)                                                                                          \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const UploadCtx *)(const void *)((w) + UPLOAD_SERVICE_OFF_CTX),                             \
        default: (UploadCtx *)(void *)((w) + UPLOAD_SERVICE_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_UPLOAD_SERVICE_BORROW persistent bytes
} UploadServiceOwnCtx;
static UploadServiceOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(upload_service_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_UPLOAD_SERVICE_BORROW));
LocusCarcerum(upload_service_span_site, MMGR_MINIMUM_SECURITY(upload_service_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_upload_service_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&upload_service_span_site.upload_service_span_cells,
                                                                PROTOCORE_UPLOAD_SERVICE_BORROW);
    }
    return s_own.borrow;
}

// End the upload that owns the file: close the file, when it is open. A close that fails is an error of the upload.
static void upload_file_close(embed_u8 *work)
{
    UploadCtx *const c = UPLOAD_SERVICE_CTX(work);
    if (c->mnt != EMBED_NULL)
    {
        c->error = (embed_bool)(!c->mnt->close(c->handle) || c->error);
        c->mnt = EMBED_NULL;
    }
    c->writer = EMBED_NULL;
}

/// @brief Stream-begin hook: accept POST @p UPLOAD_SERVICE_CTX(work)->path and open the destination file.
static embed_bool upload_stream_begin(HttpReq *req) // NOSONAR(c:S995): the stream hook type fixes it
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_upload_service_span();
    UploadCtx *const c = UPLOAD_SERVICE_CTX(work);

    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "POST", .cap = EMBED_SIZEOF("POST"),
                    .ci = EMBED_FALSE) ||
        !EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->path, .other = c->path, .cap = MAX_PATH_LEN,
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    // Another request writes the file. This body goes nowhere, and the handler answers it.
    if (c->writer != EMBED_NULL && c->writer->body_streaming)
    {
        return EMBED_TRUE;
    }
    upload_file_close(work); // a request that ended with no answer can leave its file open
    c->writer = req;
    c->error = EMBED_TRUE;
    c->written = 0;
    // The seam fails closed when nothing is mounted. Thus a cold mount answers "upload failed"
    // and not faulting.
    Mnt.active(protocore_upload_service_span());
    const protocore_mnt_backend *const mnt = MntV.backend;
    if (mnt && c->dest)
    {
        c->handle = mnt->open(c->dest, PROTOCORE_MNT_WRITE);
        if (c->handle >= 0)
        {
            c->mnt = mnt;
            c->error = EMBED_FALSE;
        }
    }
    // Stream regardless so the body is consumed and the route handler can reply.
    return EMBED_TRUE;
}

/// @brief Stream-data hook: write one body chunk to the destination file.
static void upload_stream_data(HttpReq *req, const embed_u8 *data, embed_word len) // NOSONAR(c:S995): hook type
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    UploadCtx *const c = UPLOAD_SERVICE_CTX(protocore_upload_service_span());

    if (req != c->writer || c->error)
    {
        return;
    }
    if (c->mnt->write(c->handle, data, len) != (int)len)
    {
        c->error = EMBED_TRUE;
        return;
    }
    c->written += len;
}

/// @brief Stream-abort hook: the connection of the upload ended before its body did.
static void upload_stream_abort(HttpReq *req) // NOSONAR(c:S995): hook type
{
    embed_u8 *work = protocore_upload_service_span();
    if (req == UPLOAD_SERVICE_CTX(work)->writer)
    {
        upload_file_close(work);
    }
}

/// @brief HttpRoute handler (runs at PARSE_COMPLETE): close the file and reply.
static void upload_handle(embed_u8 slot_id, HttpReq *req)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_upload_service_span();

    if (!req->body_streaming)
    {
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "POST a file body");
        return;
    }
    if (req != UPLOAD_SERVICE_CTX(work)->writer)
    {
        send_text(slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN, "another upload runs");
        return;
    }
    upload_file_close(work);
    if (UPLOAD_SERVICE_CTX(work)->error)
    {
        send_text(slot_id, 500, PROTOCORE_MIME_TEXT_PLAIN, "upload failed");
        return;
    }
    char msg[48];
    EMBED_CALL(numer.build, NumerosCfg, .out = msg, .cap = EMBED_SIZEOF(msg), .spec = UPLOAD_OK,
               .vals = (const mmgr_fval[]){MMGR_VU32((embed_u32)UPLOAD_SERVICE_CTX(work)->written)}, .nvals = 1);
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_PLAIN, msg);
}

embed_word protocore_upload_service_last_size(embed_u8 *work)
{
    return UPLOAD_SERVICE_CTX(work)->written;
}

void protocore_upload_service_begin(embed_u8 *work, const char *path, const char *dest_path)
{

    upload_file_close(work);
    UPLOAD_SERVICE_CTX(work)->path = path;
    UPLOAD_SERVICE_CTX(work)->dest = dest_path;

    HttpParser.set_stream_hooks(protocore_http_parser_span(), upload_stream_begin, upload_stream_data,
                                upload_stream_abort);
    on_http(path, HTTP_POST, upload_handle);
}

#endif // PROTOCORE_ENABLE_UPLOAD
