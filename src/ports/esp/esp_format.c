// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_format.c
 * @brief The console format write, and the format names that the prebuilt vendor objects call.
 *
 * protocore_console_format_write is the body of the printf and fprintf macros of esp_stdio.h. It writes through a
 * line on the stack, which passes each full piece to the console of the ROM.
 *
 * The vendor objects call the format functions of the C library and the ten lib_printf names. This file defines each
 * of them. Thus the linker takes none from the C library (see esp_vendor_name.h).
 *
 * Each definition takes the argument words of the call as fixed parameters. Xtensa and RISC-V ilp32 pass the words of
 * such a call where a fixed call passes them. The first ones go in registers and the rest on the stack.
 *
 * Each definition takes PROTOCORE_ESP_CALL_WORDS words. That is more than any format of a prebuilt object names. A word
 * past the ones the call passed is a word of the frame of the caller, which the format never reads.
 *
 * The functions of the v group take the list of their caller. On Xtensa the list is three words. They are the
 * address of the stack words, the address of the register words, and the offset of the next word. On RISC-V the list is
 * one address.
 */

#include "config/platform/platform.h"

#if PROTOCORE_VENDOR_ESP

#include "esp_log.h"                                     // The level of a tag (esp_log_level_get), ESP_LOG_INFO.
#include "memoria_operor/memoria_operor.h"               // The copy of the words of a list (memor.cpy).
#include "ports/esp/esp_file.h"                          // protocore_esp_stream_write
#include "ports/esp/esp_format_words/esp_format_words.h" // The order of the argument words.
#include "ports/esp/esp_stdio.h"                         // protocore_console_format_write
#include "ports/esp/esp_vendor_name.h"                   // PROTOCORE_ESP_VENDOR_NAME
#include "protocore_config.h"                            // The widths and the platform facts.
#include "sdkconfig.h"                                   // CONFIG_LOG_MAXIMUM_LEVEL
#include "verba_scribo/verba_linea.h"                    // The line under each format.

_Static_assert(EMBED_SIZEOF(embed_word) == EMBED_SIZEOF(embed_u32), "an argument word of an ESP call has 32 bits");

/** @brief The bytes of the line that passes a format to its stream in pieces. */
#define ESP_FORMAT_LINE_BYTES 128u

/** @brief The parameters of the argument words of a call, in register order. */
#define ESP_FORMAT_WORD_PARAMETERS                                                                                     \
    embed_word argument_word1, embed_word argument_word2, embed_word argument_word3, embed_word argument_word4,        \
        embed_word argument_word5, embed_word argument_word6, embed_word argument_word7, embed_word argument_word8,    \
        embed_word argument_word9, embed_word argument_word10, embed_word argument_word11, embed_word argument_word12, \
        embed_word argument_word13, embed_word argument_word14

/** @brief The argument words of a call, as the initializer of its word array. */
#define ESP_FORMAT_WORD_LIST                                                                                           \
    {argument_word1,  argument_word2,  argument_word3,  argument_word4, argument_word5,                                \
     argument_word6,  argument_word7,  argument_word8,  argument_word9, argument_word10,                               \
     argument_word11, argument_word12, argument_word13, argument_word14}

/**
 * @brief Narrows the bytes of an output to the int that the C library answers.
 *
 * @return output_length, or -1 where it passes 2147483647
 */
static int esp_format_output_count(embed_word output_length)
{
    // Explicit cast narrows a count that this line holds at 2147483647
    return (output_length > (embed_word)2147483647) ? -1 : (int)output_length;
}

/**
 * @brief Passes the bytes of a full line to the stream of the line.
 *
 * @return 1 where the stream took each byte, else 0
 */
static int esp_format_stream_flush(void *stream, const char *bytes, embed_word size)
{
    return (protocore_esp_stream_write(stream, bytes, size) == size) ? 1 : 0;
}

int protocore_console_format_write(const VerbaFormaCfg *args)
{
    char console_text[ESP_FORMAT_LINE_BYTES];
    VerbaLinea line = mmgr_line_over(console_text, EMBED_SIZEOF(console_text));

    line.flush = esp_format_stream_flush;
    const embed_word output_length = EMBED_CALL(mmgr_line_format, VerbaFormaCfg, .line = &line,
                                                .arguments = args->arguments, .argument_count = args->argument_count);

    (void)mmgr_line_flush(&line);
    return esp_format_output_count(output_length);
}

/** @brief The format of a call, its argument words, and where the output goes. */
typedef struct
{
    void *stream;              ///< the stream of the output, or EMBED_NULL for the console
    char *text;                ///< the text of the output, where the call writes one
    embed_word capacity;       ///< the bytes at text
    const char *format;        ///< the terminated format
    const embed_word *words;   ///< PROTOCORE_ESP_CALL_WORDS words
    embed_word first_register; ///< the register of words[0], or its word index in memory
} EspFormatCall;

/**
 * @brief Writes the format of a call to a line.
 *
 * @return the bytes of the whole output
 */
static embed_word esp_format_line_write(VerbaLinea *line, const EspFormatCall *args)
{
    EMBED_ALIGN(8) embed_word aligned_words[PROTOCORE_ESP_ALIGNED_WORDS] = {0u};

    EMBED_CALL(protocore_esp_words_align, EspFormatWords, .aligned = aligned_words, .format = args->format,
               .words = args->words, .first_register = args->first_register);
    return EMBED_CALL(mmgr_line_format_words, VerbaFormaCfg, .line = line, .format = args->format,
                      .argument_words = aligned_words, .word_count = PROTOCORE_ESP_ALIGNED_WORDS);
}

/**
 * @brief Writes the format of a call to a stream. A EMBED_NULL stream is the console.
 *
 * @return the bytes of the whole output, or -1 where the stream did not take them
 */
static int esp_format_stream_write(const EspFormatCall *args)
{
    char line_text[ESP_FORMAT_LINE_BYTES];
    VerbaLinea line = mmgr_line_over(line_text, EMBED_SIZEOF(line_text));

    line.flush = esp_format_stream_flush;
    line.context = args->stream;
    const embed_word output_length = esp_format_line_write(&line, args);

    // A line with no byte left has nothing for its flush, and that is not a fault
    if (line.at != 0u && !mmgr_line_flush(&line))
    {
        return -1;
    }
    return esp_format_output_count(output_length);
}

/**
 * @brief Writes the format of a call to a text, at max capacity bytes with the terminator.
 *
 * @return the bytes of the whole output
 */
static int esp_format_text_write(const EspFormatCall *args)
{
    VerbaLinea line = mmgr_line_over(args->text, args->capacity);
    const embed_word output_length = esp_format_line_write(&line, args);

    (void)mmgr_line_finish(&line);
    return esp_format_output_count(output_length);
}

#if defined(__XTENSA__)

/** @brief The registers that an Xtensa call passes its arguments in. */
#define ESP_FORMAT_REGISTER_WORDS 6u

/** @brief The index of the first word of the stack area that holds an argument. */
#define ESP_FORMAT_STACK_FIRST 8u

/** @brief The list of a caller, as Xtensa passes it. */
#define ESP_FORMAT_LIST_PARAMETERS const embed_word *stack_words, const embed_word *register_words, embed_word next_byte

/** @brief The word index of the first argument of the list. */
#define ESP_FORMAT_LIST_FIRST (next_byte / EMBED_SIZEOF(embed_word))

/** @brief Copies the words of the list to words_. */
#define ESP_FORMAT_LIST_TAKE(words_) esp_format_list_take((words_), stack_words, register_words, next_byte)

static void esp_format_list_take(embed_word *words, ESP_FORMAT_LIST_PARAMETERS)
{
    embed_word next_word = next_byte / EMBED_SIZEOF(embed_word);

    for (embed_word taken = 0u; taken < PROTOCORE_ESP_CALL_WORDS; taken++)
    {
        // The words after the last register are in the stack area, from its first argument word
        next_word = (next_word == ESP_FORMAT_REGISTER_WORDS) ? ESP_FORMAT_STACK_FIRST : next_word;
        words[taken] = (next_word < ESP_FORMAT_REGISTER_WORDS) ? register_words[next_word] : stack_words[next_word];
        next_word++;
    }
}

#else

/** @brief The list of a caller, as RISC-V passes it. */
#define ESP_FORMAT_LIST_PARAMETERS const embed_word *next_words

/** @brief The word index of the first argument of the list in memory. Its parity is the parity of the register. */
// Explicit cast gives the address of the word.
#define ESP_FORMAT_LIST_FIRST ((embed_word)((embed_address)next_words / EMBED_SIZEOF(embed_word)))

/** @brief Copies the words of the list to words_. */
#define ESP_FORMAT_LIST_TAKE(words_)                                                                                   \
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (words_), .src = next_words,                                              \
               .bytes = PROTOCORE_ESP_CALL_WORDS * EMBED_SIZEOF(embed_word))

#endif

/** @brief printf: writes a format to the console. */
int protocore_esp_printf(const char *format, ESP_FORMAT_WORD_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_printf(const char *format, ESP_FORMAT_WORD_PARAMETERS)
{
    const embed_word words[PROTOCORE_ESP_CALL_WORDS] = ESP_FORMAT_WORD_LIST;

    return EMBED_CALL(esp_format_stream_write, EspFormatCall, .format = format, .words = words, .first_register = 1u);
}
PROTOCORE_ESP_C_NAME(protocore_esp_printf, "printf");

/** @brief fprintf: writes a format to a stream. */
int protocore_esp_fprintf(void *stream, const char *format, ESP_FORMAT_WORD_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_fprintf(void *stream, const char *format, ESP_FORMAT_WORD_PARAMETERS)
{
    const embed_word words[PROTOCORE_ESP_CALL_WORDS] = ESP_FORMAT_WORD_LIST;

    return EMBED_CALL(esp_format_stream_write, EspFormatCall, .stream = stream, .format = format, .words = words,
                      .first_register = 2u);
}
PROTOCORE_ESP_C_NAME(protocore_esp_fprintf, "fprintf");

/** @brief sprintf: writes a format to a text with no bound. */
int protocore_esp_sprintf(char *text, const char *format, ESP_FORMAT_WORD_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_sprintf(char *text, const char *format, ESP_FORMAT_WORD_PARAMETERS)
{
    const embed_word words[PROTOCORE_ESP_CALL_WORDS] = ESP_FORMAT_WORD_LIST;
    return EMBED_CALL(esp_format_text_write, EspFormatCall, .text = text, .capacity = PROTOCORE_WORD_MAX,
                      .format = format, .words = words, .first_register = 2u);
}
PROTOCORE_ESP_C_NAME(protocore_esp_sprintf, "sprintf");

/** @brief snprintf: writes a format to a text, at max capacity bytes with the terminator. */
int protocore_esp_snprintf(char *text, embed_size capacity, const char *format,
                           ESP_FORMAT_WORD_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_snprintf(char *text, embed_size capacity, const char *format, ESP_FORMAT_WORD_PARAMETERS)
{
    const embed_word words[PROTOCORE_ESP_CALL_WORDS] = ESP_FORMAT_WORD_LIST;
    return EMBED_CALL(esp_format_text_write, EspFormatCall, .text = text, .capacity = capacity, .format = format,
                      .words = words, .first_register = 3u);
}
PROTOCORE_ESP_C_NAME(protocore_esp_snprintf, "snprintf");

/** @brief vprintf: writes a format to the console, with the list of the caller. */
int protocore_esp_vprintf(const char *format, ESP_FORMAT_LIST_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_vprintf(const char *format, ESP_FORMAT_LIST_PARAMETERS)
{
    embed_word words[PROTOCORE_ESP_CALL_WORDS];

    ESP_FORMAT_LIST_TAKE(words);
    return EMBED_CALL(esp_format_stream_write, EspFormatCall, .format = format, .words = words,
                      .first_register = ESP_FORMAT_LIST_FIRST);
}
PROTOCORE_ESP_C_NAME(protocore_esp_vprintf, "vprintf");

/** @brief vfprintf: writes a format to a stream, with the list of the caller. */
int protocore_esp_vfprintf(void *stream, const char *format, ESP_FORMAT_LIST_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_vfprintf(void *stream, const char *format, ESP_FORMAT_LIST_PARAMETERS)
{
    embed_word words[PROTOCORE_ESP_CALL_WORDS];

    ESP_FORMAT_LIST_TAKE(words);
    return EMBED_CALL(esp_format_stream_write, EspFormatCall, .stream = stream, .format = format, .words = words,
                      .first_register = ESP_FORMAT_LIST_FIRST);
}
PROTOCORE_ESP_C_NAME(protocore_esp_vfprintf, "vfprintf");

/** @brief vsprintf: writes a format to a text with no bound, with the list of the caller. */
int protocore_esp_vsprintf(char *text, const char *format, ESP_FORMAT_LIST_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_vsprintf(char *text, const char *format, ESP_FORMAT_LIST_PARAMETERS)
{
    embed_word words[PROTOCORE_ESP_CALL_WORDS];

    ESP_FORMAT_LIST_TAKE(words);
    return EMBED_CALL(esp_format_text_write, EspFormatCall, .text = text, .capacity = PROTOCORE_WORD_MAX,
                      .format = format, .words = words, .first_register = ESP_FORMAT_LIST_FIRST);
}
PROTOCORE_ESP_C_NAME(protocore_esp_vsprintf, "vsprintf");

/** @brief vsnprintf: writes a format to a text of capacity bytes, with the list of the caller. */
int protocore_esp_vsnprintf(char *text, embed_size capacity, const char *format,
                            ESP_FORMAT_LIST_PARAMETERS) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_vsnprintf(char *text, embed_size capacity, const char *format, ESP_FORMAT_LIST_PARAMETERS)
{
    embed_word words[PROTOCORE_ESP_CALL_WORDS];

    ESP_FORMAT_LIST_TAKE(words);
    return EMBED_CALL(esp_format_text_write, EspFormatCall, .text = text, .capacity = capacity, .format = format,
                      .words = words, .first_register = ESP_FORMAT_LIST_FIRST);
}
PROTOCORE_ESP_C_NAME(protocore_esp_vsnprintf, "vsnprintf");

/**
 * @brief Writes the text of a vendor library to the console where the log of its tag is at the info level.
 *
 * A build with a lower maximum level has no such text. The call then only counts the output.
 *
 * @return the bytes of the whole output
 */
static int esp_format_log_write(const char *tag, const EspFormatCall *args)
{
#if CONFIG_LOG_MAXIMUM_LEVEL >= 3 // ESP_LOG_INFO is an enumerator, which the preprocessor cannot read
    if (esp_log_level_get(tag) >= ESP_LOG_INFO)
    {
        return esp_format_stream_write(args);
    }
#else
    (void)tag;
#endif
    return esp_format_text_write(args);
}

_Static_assert(ESP_LOG_INFO == 3, "the level that esp_format_log_write compares is the info level");

/**
 * @brief Defines the lib_printf name of one vendor library.
 *
 * @param library_ the library, whose name starts the name of the function and is the tag of its log
 */
#define ESP_FORMAT_LOG_BINDING(library_)                                                                               \
    int protocore_esp_##library_##_printf(const char *format, ESP_FORMAT_WORD_PARAMETERS)                              \
        PROTOCORE_ESP_VENDOR_NAME(#library_ "_printf");                                                                \
    int protocore_esp_##library_##_printf(const char *format, ESP_FORMAT_WORD_PARAMETERS)                              \
    {                                                                                                                  \
        const embed_word words[PROTOCORE_ESP_CALL_WORDS] = ESP_FORMAT_WORD_LIST;                                       \
        const EspFormatCall call = {.format = format, .words = words, .first_register = 1u};                           \
        return esp_format_log_write(#library_, &call);                                                                 \
    }

ESP_FORMAT_LOG_BINDING(core)
ESP_FORMAT_LOG_BINDING(mesh)
ESP_FORMAT_LOG_BINDING(net80211)
ESP_FORMAT_LOG_BINDING(pp)
ESP_FORMAT_LOG_BINDING(sc)
ESP_FORMAT_LOG_BINDING(target)
ESP_FORMAT_LOG_BINDING(wapi)
ESP_FORMAT_LOG_BINDING(phy)
ESP_FORMAT_LOG_BINDING(rtc)
ESP_FORMAT_LOG_BINDING(coexist)

#endif // PROTOCORE_VENDOR_ESP
