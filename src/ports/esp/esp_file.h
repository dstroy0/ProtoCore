// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_file.h
 * @brief The write of a file stream, which the format names of esp_format.c share with esp_file.c.
 */

#ifndef PROTOCORE_PORTS_ESP_FILE_H
#define PROTOCORE_PORTS_ESP_FILE_H

#include "protocore_config.h"

#ifndef PROTOCORE_ESP_OPEN_FILES
/**
 * @brief The file streams that can be open at one time, with the three streams of the console.
 *
 * The default holds the ten files that a LittleFS mount of the Arduino core permits, and the three streams.
 */
#define PROTOCORE_ESP_OPEN_FILES 13
#endif

EMBED_BEGIN_DECLS

/**
 * @brief Writes @p size bytes to a stream. A EMBED_NULL stream and the two output streams are the console.
 *
 * @return the bytes that the stream took
 */
embed_word protocore_esp_stream_write(void *stream, const char *bytes, embed_word size);

EMBED_END_DECLS

#endif // PROTOCORE_PORTS_ESP_FILE_H
