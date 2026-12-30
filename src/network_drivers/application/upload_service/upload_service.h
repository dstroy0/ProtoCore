// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_UPLOAD_SERVICE_H
#define PROTOCORE_UPLOAD_SERVICE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file upload_service.h
 * @brief Streaming file upload to an Arduino FS (PROTOCORE_ENABLE_UPLOAD).
 *
 * Registers a POST route whose request body is streamed straight into a file on
 * a filesystem (the flash or an SD card) in FILE_CHUNK_SIZE pieces - the upload
 * never has to fit in RAM. Reuses the parser's streaming-body hook (the same
 * mechanism OTA uses). Thus it is zero-heap and bounded.
 *
 * One upload at a time: another one that starts while it runs gets a 503. Only one streaming
 * sink can be installed. Thus PROTOCORE_ENABLE_UPLOAD and PROTOCORE_ENABLE_OTA share the
 * parser hook - register whichever you need (not both on the same build).
 *
 * @c work is PROTOCORE_UPLOAD_SERVICE_BORROW bytes the CALLER took, at an address it knows. It is not held past the
 * call. Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*begin)(embed_u8 *, const char *, const char *);
    embed_word (*last_size)(embed_u8 *);
} UploadServiceNs;
PROTOCORE_NS_LAYOUT(UploadServiceNs, begin, last_size);

/**
 * @brief Register a streaming-upload endpoint. A `POST path` request streams .
 * @param work PROTOCORE_UPLOAD_SERVICE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param path the upload URL (e.g. "/upload")
 * @param dest_path destination file path (e.g. "/uploads/data.bin")
 */
void protocore_upload_service_begin(embed_u8 *work, const char *path, const char *dest_path);
/**
 * @brief Bytes written by the most recent upload (for handlers / tests).
 * @param work PROTOCORE_UPLOAD_SERVICE_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return The embed_word.
 */
embed_word protocore_upload_service_last_size(embed_u8 *work);

/**
 * @brief The PROTOCORE_UPLOAD_SERVICE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_upload_service_span(void);

/** @brief Module namespace. */
PROTOCORE_NS UploadServiceNs UploadService PROTOCORE_UNUSED = {.begin = protocore_upload_service_begin,
                                                               .last_size = protocore_upload_service_last_size};

EMBED_END_DECLS

#endif // PROTOCORE_UPLOAD_SERVICE_H
