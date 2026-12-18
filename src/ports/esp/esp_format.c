// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_format.c
 * @brief The console format write, and the format names that the prebuilt vendor objects call.
 *
 * protocore_console_format_write is the body of the printf and fprintf macros of esp_stdio.h. It writes through a
 * line on the stack, which passes each full piece to the console of the ROM.
 *
 * The vendor archives of the core package call printf, sprintf, snprintf, fprintf, putchar, puts, fputc, fputs, fwrite
 * and the ten lib_printf names by name.
 *
 * tools/core_package/bind_blob_format_calls.py renames each reference of a vendor archive to one of the nine C
 * library names, with `objcopy --redefine-sym`. The new name is protocore_blob_ and the old name. The global names thus
 * stay those of a C library that a sketch links.
 *
 * The ten lib_printf names are vendor names and not C library names. An asm label gives each definition its name, and
 * the archive member that the vendor built for it never comes in.
 *
 * Each definition takes the argument words of the call as fixed parameters. Xtensa and RISC-V ilp32 pass the words of
 * a variadic call where a fixed call passes them. The first ones go in registers and the rest on the stack.
 * mmgr_line_format_words then reads them in the order that the format gives.
 *
 * Each definition takes ESP_FORMAT_BLOB_WORDS words. That is more than any format of a prebuilt object names. A word
 * past the ones the call passed is a word of the frame of the caller, which the format never reads.
 *
 * Only a PlatformIO build binds the vendor archives. library.json runs pio_bind_blob_format_calls.py for each
 * PlatformIO build of the library. That script binds the archives of the Arduino package, and then it sets
 * PROTOCORE_BLOB_FORMAT_BOUND to 1. An ESP-IDF build and an Arduino CLI build keep the C library and the vendor
 * lib_printf. Thus this file is empty there.
 */

#include "config/platform/platform.h"

#ifndef PROTOCORE_BLOB_FORMAT_BOUND
/** @brief 1 where the build bound the format calls of the vendor archives, else 0. */
#define PROTOCORE_BLOB_FORMAT_BOUND 0
#endif

#if PROTOCORE_VENDOR_ESP && PROTOCORE_BLOB_FORMAT_BOUND

#include "cellularum_laboro/cellularum_laboro.h" // The length of the text of puts (cellul.len).
#include "esp_log_level.h"                       // The level of the ESP_LOGI of the vendor lib_printf (ESP_LOG_INFO).
#include "ports/esp/esp_stdio.h"                 // protocore_console_format_write
#include "protocore_config.h"                    // protocore_platform_console_write, PROTOCORE_CONSOLE_OUT
#include "sdkconfig.h"                           // CONFIG_LOG_MAXIMUM_LEVEL
#include "verba_scribo/verba_linea.h"            // the line under each format

/** @brief The bytes of the line that passes a format to the console in pieces. */
#define ESP_FORMAT_CONSOLE_BYTES 128u

/** @brief The argument words that each binding of a prebuilt call takes after its format. */
#define ESP_FORMAT_BLOB_WORDS 14u

/** @brief The parameters of the argument words of a binding, in register order. */
#define ESP_FORMAT_BLOB_WORD_PARAMETERS                                                                                \
    embed_word argument_word1, embed_word argument_word2, embed_word argument_word3, embed_word argument_word4,        \
        embed_word argument_word5, embed_word argument_word6, embed_word argument_word7, embed_word argument_word8,    \
        embed_word argument_word9, embed_word argument_word10, embed_word argument_word11, embed_word argument_word12, \
        embed_word argument_word13, embed_word argument_word14

/** @brief The argument words of a binding, as the initializer of its word array. */
#define ESP_FORMAT_BLOB_WORD_LIST                                                                                      \
    {argument_word1,  argument_word2,  argument_word3,  argument_word4, argument_word5,                                \
     argument_word6,  argument_word7,  argument_word8,  argument_word9, argument_word10,                               \
     argument_word11, argument_word12, argument_word13, argument_word14}

// The vendor lib_printf writes its text through ESP_LOGI, which compiles to nothing below the info level. The
// bindings below write nothing, and so the build stops where that level would write
EMBED_STATIC_ASSERT(CONFIG_LOG_MAXIMUM_LEVEL < ESP_LOG_INFO,
                    "the lib_printf bindings write nothing, as ESP_LOGI does only below the info level");

/**
 * @brief Passes the bytes of a full line to the console of the ROM.
 *
 * @return 1, because the console takes each byte
 */
static int esp_format_console_flush(void *context, const char *bytes, size_t size)
{
    (void)context;
    // Explicit cast keeps each count, because size_t has 32 bits on each ESP target
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, bytes, (uint32_t)size);
    return 1;
}

/**
 * @brief Narrows the bytes of an output to the int that the C library answers.
 *
 * @return output_length, or -1 where it passes INT_MAX
 */
static int esp_format_output_count(size_t output_length)
{
    // Explicit cast narrows a count that this line holds at INT_MAX
    return (output_length > (size_t)INT_MAX) ? -1 : (int)output_length;
}

int protocore_console_format_write(const VerbaFormaCfg *args)
{
    char console_text[ESP_FORMAT_CONSOLE_BYTES];
    VerbaLinea line = mmgr_line_over(console_text, sizeof console_text);

    line.flush = esp_format_console_flush;
    const size_t output_length = EMBED_CALL(mmgr_line_format, VerbaFormaCfg, .line = &line,
                                            .arguments = args->arguments, .argument_count = args->argument_count);

    (void)mmgr_line_flush(&line);
    return esp_format_output_count(output_length);
}

/**
 * @brief printf for the prebuilt objects: writes a format to the console.
 *
 * @return the bytes of the whole output
 */
int protocore_blob_printf(const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS);
int protocore_blob_printf(const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS)
{
    const embed_word argument_words[ESP_FORMAT_BLOB_WORDS] = ESP_FORMAT_BLOB_WORD_LIST;
    char console_text[ESP_FORMAT_CONSOLE_BYTES];
    VerbaLinea line = mmgr_line_over(console_text, sizeof console_text);

    line.flush = esp_format_console_flush;
    const size_t output_length = EMBED_CALL(mmgr_line_format_words, VerbaFormaCfg, .line = &line, .format = format,
                                            .argument_words = argument_words, .word_count = ESP_FORMAT_BLOB_WORDS);

    (void)mmgr_line_flush(&line);
    return esp_format_output_count(output_length);
}

/**
 * @brief sprintf for the prebuilt objects: writes a format to text with no bound.
 *
 * @return the bytes of the output
 */
int protocore_blob_sprintf(char *text, const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS);
int protocore_blob_sprintf(char *text, const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS)
{
    const embed_word argument_words[ESP_FORMAT_BLOB_WORDS] = ESP_FORMAT_BLOB_WORD_LIST;
    VerbaLinea line = mmgr_line_over(text, SIZE_MAX);
    const size_t output_length = EMBED_CALL(mmgr_line_format_words, VerbaFormaCfg, .line = &line, .format = format,
                                            .argument_words = argument_words, .word_count = ESP_FORMAT_BLOB_WORDS);

    (void)mmgr_line_finish(&line);
    return esp_format_output_count(output_length);
}

/**
 * @brief snprintf for the prebuilt objects: writes a format to text, at max capacity bytes with the terminator.
 *
 * @return the bytes of the whole output
 */
int protocore_blob_snprintf(char *text, size_t capacity, const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS);
int protocore_blob_snprintf(char *text, size_t capacity, const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS)
{
    const embed_word argument_words[ESP_FORMAT_BLOB_WORDS] = ESP_FORMAT_BLOB_WORD_LIST;
    VerbaLinea line = mmgr_line_over(text, capacity);
    const size_t output_length = EMBED_CALL(mmgr_line_format_words, VerbaFormaCfg, .line = &line, .format = format,
                                            .argument_words = argument_words, .word_count = ESP_FORMAT_BLOB_WORDS);

    (void)mmgr_line_finish(&line);
    return esp_format_output_count(output_length);
}

/**
 * @brief putchar for the prebuilt objects: writes one byte to the console.
 *
 * @return the byte, as an unsigned char converted to int, as the C standard asks
 */
int protocore_blob_putchar(int character);
int protocore_blob_putchar(int character)
{
    // Explicit cast takes the low byte of the int, as the C standard's putchar writes it
    const char byte = (char)(unsigned char)character;

    (void)esp_format_console_flush(NULL, &byte, 1u);
    return (int)(unsigned char)character;
}

/**
 * @brief puts for the prebuilt objects: writes a text and a newline to the console.
 *
 * @return 1, a value that is not negative, as the C standard asks
 */
int protocore_blob_puts(const char *text);
int protocore_blob_puts(const char *text)
{
    const size_t text_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX);

    (void)esp_format_console_flush(NULL, text, text_length);
    (void)esp_format_console_flush(NULL, "\n", 1u);
    return 1;
}

/**
 * @brief fprintf for the vendor archives: writes a format to the console, whatever the stream is.
 *
 * @return the bytes of the whole output
 */
int protocore_blob_fprintf(void *stream, const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS);
int protocore_blob_fprintf(void *stream, const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS)
{
    (void)stream;
    return protocore_blob_printf(format, argument_word1, argument_word2, argument_word3, argument_word4, argument_word5,
                                 argument_word6, argument_word7, argument_word8, argument_word9, argument_word10,
                                 argument_word11, argument_word12, argument_word13, argument_word14);
}

/**
 * @brief fputc for the vendor archives: writes one byte to the console, whatever the stream is.
 *
 * @return the byte, as an unsigned char converted to int
 */
int protocore_blob_fputc(int character, void *stream);
int protocore_blob_fputc(int character, void *stream)
{
    (void)stream;
    return protocore_blob_putchar(character);
}

/**
 * @brief fputs for the vendor archives: writes a text to the console, whatever the stream is.
 *
 * @return 1, a value that is not negative, as the C standard asks
 */
int protocore_blob_fputs(const char *text, void *stream);
int protocore_blob_fputs(const char *text, void *stream)
{
    (void)stream;
    const size_t text_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = SIZE_MAX);

    (void)esp_format_console_flush(NULL, text, text_length);
    return 1;
}

/**
 * @brief fwrite for the vendor archives: writes element_count elements to the console, whatever the stream is.
 *
 * @return element_count, because the console takes each byte
 */
size_t protocore_blob_fwrite(const void *elements, size_t element_size, size_t element_count, void *stream);
size_t protocore_blob_fwrite(const void *elements, size_t element_size, size_t element_count, void *stream)
{
    (void)stream;
    // The product of a size and a count of elements that exist in memory does not wrap
    (void)esp_format_console_flush(NULL, (const char *)elements, element_size * element_count);
    return element_count;
}

/**
 * @brief The count of a format, which the vendor lib_printf answers and writes nowhere at this log level.
 *
 * @return the bytes of the whole output
 */
static int esp_format_blob_log_count(const char *format, const embed_word *argument_words)
{
    VerbaLinea counted_line = mmgr_line_over(NULL, 0u);

    return esp_format_output_count(EMBED_CALL(mmgr_line_format_words, VerbaFormaCfg, .line = &counted_line,
                                              .format = format, .argument_words = argument_words,
                                              .word_count = ESP_FORMAT_BLOB_WORDS));
}

/**
 * @brief Defines the binding of one lib_printf name of the prebuilt objects.
 *
 * @param name_ the name that the prebuilt objects call
 */
#define ESP_FORMAT_BLOB_LOG_BINDING(name_)                                                                             \
    int protocore_blob_##name_(const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS) __asm__(#name_);                   \
    int protocore_blob_##name_(const char *format, ESP_FORMAT_BLOB_WORD_PARAMETERS)                                    \
    {                                                                                                                  \
        const embed_word argument_words[ESP_FORMAT_BLOB_WORDS] = ESP_FORMAT_BLOB_WORD_LIST;                            \
        return esp_format_blob_log_count(format, argument_words);                                                      \
    }

ESP_FORMAT_BLOB_LOG_BINDING(core_printf)
ESP_FORMAT_BLOB_LOG_BINDING(mesh_printf)
ESP_FORMAT_BLOB_LOG_BINDING(net80211_printf)
ESP_FORMAT_BLOB_LOG_BINDING(pp_printf)
ESP_FORMAT_BLOB_LOG_BINDING(sc_printf)
ESP_FORMAT_BLOB_LOG_BINDING(target_printf)
ESP_FORMAT_BLOB_LOG_BINDING(wapi_printf)
ESP_FORMAT_BLOB_LOG_BINDING(phy_printf)
ESP_FORMAT_BLOB_LOG_BINDING(rtc_printf)
ESP_FORMAT_BLOB_LOG_BINDING(coexist_printf)

#endif // PROTOCORE_VENDOR_ESP && PROTOCORE_BLOB_FORMAT_BOUND
