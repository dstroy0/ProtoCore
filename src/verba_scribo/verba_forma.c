/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file verba_forma.c
 * @brief Writes a format text and its arguments to a line through the entries of verba_linea.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-03
 *
 * @note cellul.chr finds each % a word at a time. The text between two conversions goes to the line in one
 *       piece.
 * @note A number goes into a buffer of its own first, as in verba_linea. The prefix, the zeros and the spaces of
 *       its field width then go around it.
 * @note The walk allocates nothing. Each buffer is on the stack and has a fixed bound.
 */
#include "verba_scribo/verba_forma.h"
#include "ascii_persona_bitorum/ascii_persona_bitorum.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "verba_scribo/verba_scribo.h"

/**
 * @brief Bytes the digits of an integer take: 22 octal digits of 64 bits, with more room.
 */
#define FORMA_INTEGER_DIGIT_BYTES 32u

/**
 * @brief Bytes the text of a floating-point value takes: a sign, 20 integer digits, a point and 18 decimals, or the
 *        exponent form, with more room.
 */
#define FORMA_DOUBLE_TEXT_BYTES 64u

/**
 * @brief The max field width and the max precision. A larger one in a format goes down to this.
 */
#define FORMA_FIELD_WIDTH_MAX 4096u

/**
 * @brief The max zeros that one call of mmgr_line_decimal writes, the max digit count it takes.
 */
#define FORMA_ZERO_RUN_MAX 255u

/**
 * @brief The precision of a floating-point conversion that gives none.
 */
#define FORMA_DOUBLE_PRECISION_DEFAULT 6u

/**
 * @brief The flag characters of a conversion specification, and their terminator.
 */
static EMBED_PASS_MEMORY const char s_forma_flag_characters[] = "-+ #0";

/**
 * @brief The decimal digits, and their terminator, for the span of a field width or a precision.
 */
static EMBED_PASS_MEMORY const char s_forma_decimal_digits[] = "0123456789";

/**
 * @brief The text that %s writes for a NULL address.
 */
static EMBED_PASS_MEMORY const char s_forma_null_text[] = "(null)";

/**
 * @brief Where the arguments of a format come from: tagged arguments, or the argument words of a call.
 *
 * @note Exactly one of arguments and argument_words is not NULL.
 */
typedef struct
{
    const VerbaFormaArgument *arguments; /**< The tagged arguments, or NULL [BORROWS]. */
    const embed_word *argument_words;    /**< The argument words, or NULL [BORROWS]. */
    size_t entry_count;                  /**< Entries at arguments, or words at argument_words. */
    size_t next_entry;                   /**< The entry or the word that the next conversion reads. */
} FormaArgumentSource;

/**
 * @brief One conversion specification of a format, as its text gives it.
 */
typedef struct
{
    embed_bool left_justified; /**< The - flag: the spaces go after the text. */
    embed_bool plus_sign;      /**< The + flag: a signed value with no minus sign gets a plus sign. */
    embed_bool space_sign;     /**< The space flag: a signed value with no minus sign gets a space. */
    embed_bool alternate_form; /**< The # flag: 0x before hex, a 0 before octal. */
    embed_bool zero_padded;    /**< The 0 flag: zeros fill the field width after the sign. */
    embed_bool has_precision;  /**< Whether the specification gives a precision. */
    size_t field_width;        /**< The fewest bytes that the conversion writes. */
    size_t precision;          /**< The precision, where has_precision is set. */
    unsigned int integer_bits; /**< The bits of an integer argument, from the length modifier. */
    char specifier;            /**< The conversion specifier, or 0 where the format ends first. */
    size_t text_length;        /**< Bytes from the % to the conversion specifier. */
} FormaConversion;

/**
 * @brief Reads the next argument words as a value of value_bits bits.
 *
 * @param[in,out] source     The argument words [BORROWS].
 * @param[in]     value_bits The bits of the value: 8, 16, 32 or 64.
 * @return                   The value, or 0 past the last word.
 * @note A value of no more bits than a word takes one word, as a call promotes it. A wider value takes the words
 *       that hold it, and starts at a multiple of that word count.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t forma_argument_words_read(FormaArgumentSource *source, unsigned int value_bits)
{
    const size_t value_bytes = value_bits / 8u;
    const size_t words_taken = (value_bytes <= sizeof(embed_word)) ? 1u : (value_bytes / sizeof(embed_word));
    const size_t first_word = ((source->next_entry + words_taken - 1u) / words_taken) * words_taken;

    if ((first_word >= source->entry_count) || (words_taken > (source->entry_count - first_word)))
    {
        source->next_entry = source->entry_count;
        return 0u;
    }
    source->next_entry = first_word + words_taken;
    if (words_taken == 1u)
    {
        // Explicit cast widens a word to the 64 bits that each conversion reads
        return (uint64_t)source->argument_words[first_word];
    }
    if (value_bytes == sizeof(uint32_t))
    {
        uint32_t narrow_value = 0u;

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &narrow_value, .src = &source->argument_words[first_word],
                   .bytes = sizeof narrow_value);
        return narrow_value;
    }
    uint64_t wide_value = 0u;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &wide_value, .src = &source->argument_words[first_word],
               .bytes = sizeof wide_value);
    return wide_value;
}

/**
 * @brief Reads the next argument as an integer of integer_bits bits.
 *
 * @param[in,out] source       The arguments [BORROWS].
 * @param[in]     integer_bits The bits of the integer.
 * @return                     The bits of the argument, or 0 past the last argument.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t forma_integer_argument_read(FormaArgumentSource *source,
                                                                    unsigned int integer_bits)
{
    if (source->arguments == NULL)
    {
        return forma_argument_words_read(source, integer_bits);
    }
    if (source->next_entry >= source->entry_count)
    {
        return 0u;
    }
    const VerbaFormaArgument *const argument = &source->arguments[source->next_entry];

    source->next_entry += 1u;
    switch (argument->tag)
    {
    case VERBA_FORMA_TAG_SIGNED:
        // Explicit cast keeps the two's complement bits of the value, which the cut to integer_bits reads
        return (uint64_t)argument->value.signed_value;
    case VERBA_FORMA_TAG_DOUBLE:
        // Explicit casts take the integer part of the value, as a cast in C does
        return (uint64_t)(int64_t)argument->value.double_value;
    case VERBA_FORMA_TAG_ADDRESS:
        // Explicit casts take the address as an integer, which uintptr_t holds
        return (uint64_t)(uintptr_t)argument->value.address;
    case VERBA_FORMA_TAG_UNSIGNED:
    default:
        return argument->value.unsigned_value;
    }
}

/**
 * @brief Reads the next argument as a double.
 *
 * @param[in,out] source The arguments [BORROWS].
 * @return               The value, or 0 past the last argument.
 * @note A call passes a float as a double, and so the argument words always hold 64 bits.
 */
EMBED_HOST_DEVICE EMBED_INLINE double forma_double_argument_read(FormaArgumentSource *source)
{
    if (source->arguments == NULL)
    {
        const uint64_t double_bits = forma_argument_words_read(source, 64u);
        double double_value = 0.0;

        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &double_value, .src = &double_bits, .bytes = sizeof double_value);
        return double_value;
    }
    if (source->next_entry >= source->entry_count)
    {
        return 0.0;
    }
    const VerbaFormaArgument *const argument = &source->arguments[source->next_entry];

    source->next_entry += 1u;
    switch (argument->tag)
    {
    case VERBA_FORMA_TAG_SIGNED:
        // Explicit cast converts the integer, as a cast in C does
        return (double)argument->value.signed_value;
    case VERBA_FORMA_TAG_UNSIGNED:
        // Explicit cast converts the integer, as a cast in C does
        return (double)argument->value.unsigned_value;
    case VERBA_FORMA_TAG_ADDRESS:
        return 0.0;
    case VERBA_FORMA_TAG_DOUBLE:
    default:
        return argument->value.double_value;
    }
}

/**
 * @brief Reads the next argument as an address.
 *
 * @param[in,out] source The arguments [BORROWS].
 * @return               The address, or NULL past the last argument.
 */
EMBED_HOST_DEVICE EMBED_INLINE const void *forma_address_argument_read(FormaArgumentSource *source)
{
    if ((source->arguments != NULL) && (source->next_entry < source->entry_count) &&
        (source->arguments[source->next_entry].tag == VERBA_FORMA_TAG_ADDRESS))
    {
        const void *const address = source->arguments[source->next_entry].value.address;

        source->next_entry += 1u;
        return address;
    }
    // Explicit casts take an integer of the width of an address back to the address it holds
    return (const void *)(uintptr_t)forma_integer_argument_read(source, 8u * (unsigned int)sizeof(void *));
}

/**
 * @brief Holds a field width or a precision at FORMA_FIELD_WIDTH_MAX.
 *
 * @param[in] requested_count The count that the format gives.
 * @return                    requested_count, or FORMA_FIELD_WIDTH_MAX where it is more.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_field_count_bound(uint64_t requested_count)
{
    // Explicit cast narrows a count that this line holds at FORMA_FIELD_WIDTH_MAX
    return (size_t)((requested_count < FORMA_FIELD_WIDTH_MAX) ? requested_count : FORMA_FIELD_WIDTH_MAX);
}

/**
 * @brief Reads a field width or a precision of * from the next argument, an int.
 *
 * @param[in,out] source      The arguments [BORROWS].
 * @param[out]    field_count The magnitude of the int [BORROWS].
 * @return                    EMBED_TRUE where the int is negative.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool forma_star_argument_read(FormaArgumentSource *source, size_t *field_count)
{
    // Explicit casts take the low bits of the argument as the int that a call passes
    const int64_t star_value =
        (int64_t)(int)(unsigned int)forma_integer_argument_read(source, 8u * (unsigned int)sizeof(int));
    const embed_bool negative = (star_value < 0) ? EMBED_TRUE : EMBED_FALSE;

    // Explicit cast takes the magnitude of an int, which 64 bits hold
    *field_count = forma_field_count_bound((negative != EMBED_FALSE) ? (uint64_t)(-star_value) : (uint64_t)star_value);
    return negative;
}

/**
 * @brief Reports whether a run of flag characters holds one flag.
 *
 * @param[in] flag_run    The run of flag characters [BORROWS].
 * @param[in] run_length  Bytes of the run.
 * @param[in] flag        The flag.
 * @return                EMBED_TRUE where the run holds the flag.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool forma_flag_present(const char *flag_run, size_t run_length, char flag)
{
    // Explicit cast takes the byte of a flag, which is ASCII
    return (EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = flag_run, .cap = run_length, .byte = (uint8_t)flag) != NULL)
               ? EMBED_TRUE
               : EMBED_FALSE;
}

/**
 * @brief Reads a run of decimal digits as a field width or a precision.
 *
 * @param[in]  digit_run   The first byte of the run [BORROWS].
 * @param[out] field_count The count, or 0 where the run is empty [BORROWS].
 * @return                 Bytes of the run.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_decimal_count_read(const char *digit_run, size_t *field_count)
{
    const size_t digit_count =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = digit_run, .cap = SIZE_MAX, .other = s_forma_decimal_digits);

    *field_count = (digit_count == 0u)
                       ? 0u
                       : forma_field_count_bound(EMBED_CALL(cellul.to_ulong, TransfiguroCfg, .src = digit_run));
    return digit_count;
}

/**
 * @brief Reads a length modifier as the bits of the integer argument.
 *
 * @param[in]  modifier     The first byte after the precision [BORROWS].
 * @param[out] integer_bits The bits of an integer argument [BORROWS].
 * @return                  Bytes of the length modifier: 0, 1 or 2.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_length_modifier_read(const char *modifier, unsigned int *integer_bits)
{
    switch (modifier[0])
    {
    case 'h':
        *integer_bits = (modifier[1] == 'h') ? 8u : (8u * (unsigned int)sizeof(short));
        return (modifier[1] == 'h') ? 2u : 1u;
    case 'l':
        *integer_bits = (modifier[1] == 'l') ? 64u : (8u * (unsigned int)sizeof(long));
        return (modifier[1] == 'l') ? 2u : 1u;
    case 'q':
    case 'j':
    case 'L':
        *integer_bits = 64u;
        return 1u;
    case 'z':
        *integer_bits = 8u * (unsigned int)sizeof(size_t);
        return 1u;
    case 't':
        *integer_bits = 8u * (unsigned int)sizeof(ptrdiff_t);
        return 1u;
    default:
        *integer_bits = 8u * (unsigned int)sizeof(int);
        return 0u;
    }
}

/**
 * @brief Reads one conversion specification, from its % to its conversion specifier.
 *
 * @param[in]     percent    The % [BORROWS].
 * @param[in,out] source     The arguments, which a field width or a precision of * reads [BORROWS].
 * @param[out]    conversion The conversion specification [BORROWS].
 * @return                   The first byte after the conversion specifier.
 */
EMBED_HOST_DEVICE EMBED_INLINE const char *forma_conversion_read(const char *percent, FormaArgumentSource *source,
                                                                 FormaConversion *conversion)
{
    const char *cursor = percent + 1u;
    const size_t flag_count =
        EMBED_CALL(cellul.span, CatenaFinitaCfg, .src = cursor, .cap = SIZE_MAX, .other = s_forma_flag_characters);

    conversion->left_justified = forma_flag_present(cursor, flag_count, '-');
    conversion->plus_sign = forma_flag_present(cursor, flag_count, '+');
    conversion->space_sign = forma_flag_present(cursor, flag_count, ' ');
    conversion->alternate_form = forma_flag_present(cursor, flag_count, '#');
    conversion->zero_padded = forma_flag_present(cursor, flag_count, '0');
    cursor += flag_count;
    if (cursor[0] == '*')
    {
        // A negative field width of * is the - flag and the magnitude, as the C library reads it
        if (forma_star_argument_read(source, &conversion->field_width) != EMBED_FALSE)
        {
            conversion->left_justified = EMBED_TRUE;
        }
        cursor += 1u;
    }
    else
    {
        cursor += forma_decimal_count_read(cursor, &conversion->field_width);
    }
    if (cursor[0] == '.')
    {
        cursor += 1u;
        conversion->has_precision = EMBED_TRUE;
        if (cursor[0] == '*')
        {
            // A negative precision of * is no precision, as the C library reads it
            if (forma_star_argument_read(source, &conversion->precision) != EMBED_FALSE)
            {
                conversion->has_precision = EMBED_FALSE;
            }
            cursor += 1u;
        }
        else
        {
            cursor += forma_decimal_count_read(cursor, &conversion->precision);
        }
    }
    cursor += forma_length_modifier_read(cursor, &conversion->integer_bits);
    conversion->specifier = cursor[0];
    if (cursor[0] != '\0')
    {
        cursor += 1u;
    }
    // Explicit cast takes the distance from the % forward to the end of the specification, which is not negative
    conversion->text_length = (size_t)(cursor - percent);
    return cursor;
}

/**
 * @brief Writes space_count spaces.
 *
 * @param[in,out] line        The line [BORROWS].
 * @param[in]     space_count Spaces to write, at max FORMA_FIELD_WIDTH_MAX.
 */
EMBED_HOST_DEVICE EMBED_INLINE void forma_spaces_write(VerbaLinea *line, size_t space_count)
{
    if (space_count > 0u)
    {
        // Explicit cast narrows a count of at max FORMA_FIELD_WIDTH_MAX, which an unsigned int holds
        mmgr_line_put_right(line, "", (unsigned int)space_count);
    }
}

/**
 * @brief Writes zero_count zeros, FORMA_ZERO_RUN_MAX at a time.
 *
 * @param[in,out] line       The line [BORROWS].
 * @param[in]     zero_count Zeros to write.
 */
EMBED_HOST_DEVICE EMBED_INLINE void forma_zeros_write(VerbaLinea *line, size_t zero_count)
{
    for (size_t zeros_left = zero_count; zeros_left > 0u;)
    {
        const size_t zero_run = (zeros_left < FORMA_ZERO_RUN_MAX) ? zeros_left : FORMA_ZERO_RUN_MAX;

        // Explicit cast narrows a run of at max FORMA_ZERO_RUN_MAX, which an unsigned int holds
        mmgr_line_decimal(line, 0u, (unsigned int)zero_run);
        zeros_left -= zero_run;
    }
}

/**
 * @brief Writes a field: a prefix, zeros and the text of the value, with the spaces of the field width before them
 *        or after them.
 *
 * @param[in,out] line          The line [BORROWS].
 * @param[in]     conversion    The conversion specification [BORROWS].
 * @param[in]     prefix        The sign or the 0x, or NULL [BORROWS].
 * @param[in]     prefix_length Bytes of prefix.
 * @param[in]     zero_count    Zeros between the prefix and the value text.
 * @param[in]     value_text    The text of the value [BORROWS].
 * @param[in]     value_length  Bytes of value_text.
 * @return                      Bytes of the whole field.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_field_write(VerbaLinea *line, const FormaConversion *conversion,
                                                        const char *prefix, size_t prefix_length, size_t zero_count,
                                                        const char *value_text, size_t value_length)
{
    const size_t content_length = prefix_length + zero_count + value_length;
    const size_t space_count =
        (conversion->field_width > content_length) ? (conversion->field_width - content_length) : 0u;

    if (conversion->left_justified == EMBED_FALSE)
    {
        forma_spaces_write(line, space_count);
    }
    (void)mmgr_line_put_n(line, prefix, prefix_length);
    forma_zeros_write(line, zero_count);
    (void)mmgr_line_put_n(line, value_text, value_length);
    if (conversion->left_justified != EMBED_FALSE)
    {
        forma_spaces_write(line, space_count);
    }
    return content_length + space_count;
}

/**
 * @brief Folds a text to upper case.
 *
 * @param[in,out] text        The text [BORROWS].
 * @param[in]     text_length Bytes of text.
 * @note Each byte is a step of the fold, and so the walk reads one byte at a time.
 */
EMBED_HOST_DEVICE EMBED_INLINE void forma_upper_case_fold(char *text, size_t text_length)
{
    for (size_t byte_index = 0u; byte_index < text_length; byte_index += 1u)
    {
        // Explicit casts take the byte as ASCII and the folded byte back as a char
        text[byte_index] = (char)EMBED_CALL(ascii.upper, AsciiCfg, .byte = (uint8_t)text[byte_index]);
    }
}

/**
 * @brief Writes an integer conversion: d i u o x X p.
 *
 * @param[in,out] line       The line [BORROWS].
 * @param[in]     conversion The conversion specification [BORROWS].
 * @param[in,out] source     The arguments [BORROWS].
 * @return                   Bytes of the whole field.
 * @note A precision of 0 and a value of 0 write no digit. The # flag of octal then writes one 0.
 * @note The 0 flag fills the field width with zeros after the prefix. A precision turns it off.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_integer_conversion_write(VerbaLinea *line,
                                                                     const FormaConversion *conversion,
                                                                     FormaArgumentSource *source)
{
    const char specifier = conversion->specifier;
    const embed_bool address_specifier = (specifier == 'p') ? EMBED_TRUE : EMBED_FALSE;
    const embed_bool signed_specifier = ((specifier == 'd') || (specifier == 'i')) ? EMBED_TRUE : EMBED_FALSE;
    const embed_bool hex_specifier =
        ((specifier == 'x') || (specifier == 'X') || (address_specifier != EMBED_FALSE)) ? EMBED_TRUE : EMBED_FALSE;
    const unsigned int integer_bits =
        (address_specifier != EMBED_FALSE) ? (8u * (unsigned int)sizeof(void *)) : conversion->integer_bits;
    // Explicit casts take the address as an integer, which uintptr_t holds
    const uint64_t argument_bits = (address_specifier != EMBED_FALSE)
                                       ? (uint64_t)(uintptr_t)forma_address_argument_read(source)
                                       : forma_integer_argument_read(source, integer_bits);
    const uint64_t width_mask = (integer_bits >= 64u) ? ~0ULL : ((1ULL << integer_bits) - 1u);
    const uint64_t cut_value = argument_bits & width_mask;
    const embed_bool negative = ((signed_specifier != EMBED_FALSE) && (((cut_value >> (integer_bits - 1u)) & 1u) != 0u))
                                    ? EMBED_TRUE
                                    : EMBED_FALSE;
    const uint64_t magnitude = (negative != EMBED_FALSE) ? ((~cut_value + 1u) & width_mask) : cut_value;
    const uint8_t base = (hex_specifier != EMBED_FALSE) ? 16u : ((specifier == 'o') ? 8u : 10u);
    char digits[FORMA_INTEGER_DIGIT_BYTES];
    size_t digit_count = 0u;

    if ((conversion->has_precision == EMBED_FALSE) || (conversion->precision > 0u) || (magnitude != 0u))
    {
        digit_count = EMBED_CALL(verba_numerus.uint, VerbaNumerusCfg, .out = digits, .cap = sizeof digits, .at = 0u,
                                 .val = magnitude, .base = base, .min = 1u);
    }
    if (specifier == 'X')
    {
        forma_upper_case_fold(digits, digit_count);
    }
    char prefix[2];
    size_t prefix_length = 0u;

    if (signed_specifier != EMBED_FALSE)
    {
        if ((negative != EMBED_FALSE) || (conversion->plus_sign != EMBED_FALSE) ||
            (conversion->space_sign != EMBED_FALSE))
        {
            prefix[0] = (negative != EMBED_FALSE) ? '-' : ((conversion->plus_sign != EMBED_FALSE) ? '+' : ' ');
            prefix_length = 1u;
        }
    }
    else if ((address_specifier != EMBED_FALSE) ||
             ((hex_specifier != EMBED_FALSE) && (conversion->alternate_form != EMBED_FALSE) && (magnitude != 0u)))
    {
        prefix[0] = '0';
        prefix[1] = (specifier == 'X') ? 'X' : 'x';
        prefix_length = 2u;
    }
    size_t zero_count = ((conversion->has_precision != EMBED_FALSE) && (conversion->precision > digit_count))
                            ? (conversion->precision - digit_count)
                            : 0u;

    if ((specifier == 'o') && (conversion->alternate_form != EMBED_FALSE) && (zero_count == 0u) &&
        ((digit_count == 0u) || (digits[0] != '0')))
    {
        zero_count = 1u;
    }
    const size_t content_length = prefix_length + zero_count + digit_count;

    if ((conversion->zero_padded != EMBED_FALSE) && (conversion->left_justified == EMBED_FALSE) &&
        (conversion->has_precision == EMBED_FALSE) && (conversion->field_width > content_length))
    {
        zero_count += conversion->field_width - content_length;
    }
    return forma_field_write(line, conversion, prefix, prefix_length, zero_count, digits, digit_count);
}

/**
 * @brief Writes a floating-point conversion: f F e E g G.
 *
 * @param[in,out] line       The line [BORROWS].
 * @param[in]     conversion The conversion specification [BORROWS].
 * @param[in,out] source     The arguments [BORROWS].
 * @return                   Bytes of the whole field.
 * @note The digits are those of mmgr_line_fixed, mmgr_line_exponent and mmgr_line_general, which round from the
 *       exact value of the double, an exact tie to the even digit.
 * @note The 0 flag fills the field width with zeros after the sign. An infinity or a NaN gets spaces.
 * @warning f holds its precision at MMGR_FIXED_MAX_DECIMALS, and e and g hold theirs at MMGR_G_MAX_SIG. f writes a
 *          magnitude past 64 bits of integer part at ten significant digits, as mmgr_line_fixed does.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_double_conversion_write(VerbaLinea *line, const FormaConversion *conversion,
                                                                    FormaArgumentSource *source)
{
    const double double_value = forma_double_argument_read(source);
    const char specifier = conversion->specifier;
    // Explicit cast narrows a precision of at max FORMA_FIELD_WIDTH_MAX, which an unsigned int holds
    const unsigned int precision = (conversion->has_precision != EMBED_FALSE) ? (unsigned int)conversion->precision
                                                                              : FORMA_DOUBLE_PRECISION_DEFAULT;
    char value_text[FORMA_DOUBLE_TEXT_BYTES];
    VerbaLinea value_line = mmgr_line_over(value_text, sizeof value_text);

    if ((specifier == 'f') || (specifier == 'F'))
    {
        mmgr_line_fixed(&value_line, double_value, precision, 0u, conversion->plus_sign);
    }
    else if ((specifier == 'e') || (specifier == 'E'))
    {
        mmgr_line_exponent(&value_line, double_value, precision, 0u, conversion->plus_sign);
    }
    else
    {
        mmgr_line_general(&value_line, double_value, (precision == 0u) ? 1u : precision, 0u, conversion->plus_sign);
    }
    const size_t value_length = mmgr_line_finish(&value_line);

    if ((specifier == 'F') || (specifier == 'E') || (specifier == 'G'))
    {
        forma_upper_case_fold(value_text, value_length);
    }
    const embed_bool text_has_sign =
        ((value_length > 0u) && ((value_text[0] == '-') || (value_text[0] == '+'))) ? EMBED_TRUE : EMBED_FALSE;
    const char space_character = ' ';
    const char *const prefix = (text_has_sign != EMBED_FALSE)
                                   ? value_text
                                   : ((conversion->space_sign != EMBED_FALSE) ? &space_character : NULL);
    const size_t prefix_length = (prefix != NULL) ? 1u : 0u;
    const size_t sign_length = (text_has_sign != EMBED_FALSE) ? 1u : 0u;
    const embed_bool finite =
        ((EMBED_CALL(verba_fractio.is_inf, VerbaFractioCfg, .real = double_value) == EMBED_FALSE) &&
         (EMBED_CALL(verba_fractio.is_nan, VerbaFractioCfg, .real = double_value) == EMBED_FALSE))
            ? EMBED_TRUE
            : EMBED_FALSE;
    const size_t content_length = prefix_length + (value_length - sign_length);
    const size_t zero_count =
        ((conversion->zero_padded != EMBED_FALSE) && (conversion->left_justified == EMBED_FALSE) &&
         (finite != EMBED_FALSE) && (conversion->field_width > content_length))
            ? (conversion->field_width - content_length)
            : 0u;

    return forma_field_write(line, conversion, prefix, prefix_length, zero_count, value_text + sign_length,
                             value_length - sign_length);
}

/**
 * @brief Writes a text conversion: s.
 *
 * @param[in,out] line       The line [BORROWS].
 * @param[in]     conversion The conversion specification [BORROWS].
 * @param[in,out] source     The arguments [BORROWS].
 * @return                   Bytes of the whole field.
 * @note A precision bounds the read of the text. With none, the read stops at the terminator.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_text_conversion_write(VerbaLinea *line, const FormaConversion *conversion,
                                                                  FormaArgumentSource *source)
{
    const void *const address = forma_address_argument_read(source);
    // Explicit cast takes the address of a text as the bytes it holds
    const char *const text = (address != NULL) ? (const char *)address : s_forma_null_text;
    const size_t text_length =
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text,
                   .cap = (conversion->has_precision != EMBED_FALSE) ? conversion->precision : SIZE_MAX);

    return forma_field_write(line, conversion, NULL, 0u, 0u, text, text_length);
}

/**
 * @brief Writes a character conversion: c.
 *
 * @param[in,out] line       The line [BORROWS].
 * @param[in]     conversion The conversion specification [BORROWS].
 * @param[in,out] source     The arguments [BORROWS].
 * @return                   Bytes of the whole field.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_character_conversion_write(VerbaLinea *line,
                                                                       const FormaConversion *conversion,
                                                                       FormaArgumentSource *source)
{
    // Explicit cast takes the low byte of the int that a call passes, as the C library writes it
    const char character = (char)(uint8_t)forma_integer_argument_read(source, 8u * (unsigned int)sizeof(int));

    return forma_field_write(line, conversion, NULL, 0u, 0u, &character, 1u);
}

/**
 * @brief Writes one conversion.
 *
 * @param[in,out] line       The line [BORROWS].
 * @param[in]     conversion The conversion specification [BORROWS].
 * @param[in,out] source     The arguments [BORROWS].
 * @param[in]     percent    The % of the conversion specification [BORROWS].
 * @return                   Bytes of the whole field.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_conversion_write(VerbaLinea *line, const FormaConversion *conversion,
                                                             FormaArgumentSource *source, const char *percent)
{
    switch (conversion->specifier)
    {
    case 'd':
    case 'i':
    case 'u':
    case 'o':
    case 'x':
    case 'X':
    case 'p':
        return forma_integer_conversion_write(line, conversion, source);
    case 'f':
    case 'F':
    case 'e':
    case 'E':
    case 'g':
    case 'G':
        return forma_double_conversion_write(line, conversion, source);
    case 's':
        return forma_text_conversion_write(line, conversion, source);
    case 'c':
        return forma_character_conversion_write(line, conversion, source);
    case '%':
        mmgr_line_ch(line, '%');
        return 1u;
    case 'n':
        // The walk stores no count through an address of the caller. It takes the argument and writes nothing
        (void)forma_address_argument_read(source);
        return 0u;
    case '\0':
        return 0u;
    default:
        (void)mmgr_line_put_n(line, percent, conversion->text_length);
        return conversion->text_length;
    }
}

/**
 * @brief Writes a format: the text between two conversions in one piece, and each conversion in turn.
 *
 * @param[in,out] line   The line [BORROWS].
 * @param[in]     format The terminated format [BORROWS].
 * @param[in,out] source The arguments [BORROWS].
 * @return               Bytes of the whole output.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t forma_format_write(VerbaLinea *line, const char *format,
                                                         FormaArgumentSource *source)
{
    size_t output_length = 0u;
    const char *cursor = format;

    for (;;)
    {
        const char *const percent =
            EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = cursor, .cap = SIZE_MAX, .byte = '%');

        if (percent == NULL)
        {
            const size_t tail_length = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = cursor, .cap = SIZE_MAX);

            (void)mmgr_line_put_n(line, cursor, tail_length);
            return output_length + tail_length;
        }
        // Explicit cast takes the distance from cursor forward to the %, which is not negative
        const size_t literal_length = (size_t)(percent - cursor);
        FormaConversion conversion = {EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE,
                                      0u,          0u,          0u,          '\0',        0u};

        (void)mmgr_line_put_n(line, cursor, literal_length);
        output_length += literal_length;
        cursor = forma_conversion_read(percent, source, &conversion);
        output_length += forma_conversion_write(line, &conversion, source, percent);
    }
}

EMBED_HOST_DEVICE size_t mmgr_line_format(const VerbaFormaCfg *args)
{
    if ((args->argument_count == 0u) || (args->arguments[0].tag != VERBA_FORMA_TAG_ADDRESS) ||
        (args->arguments[0].value.address == NULL))
    {
        return 0u;
    }
    FormaArgumentSource source = {args->arguments, NULL, args->argument_count, 1u};

    // Explicit cast takes the address of the format as the bytes it holds
    return forma_format_write(args->line, (const char *)args->arguments[0].value.address, &source);
}

EMBED_HOST_DEVICE size_t mmgr_line_format_words(const VerbaFormaCfg *args)
{
    if (args->format == NULL)
    {
        return 0u;
    }
    FormaArgumentSource source = {NULL, args->argument_words, args->word_count, 0u};

    return forma_format_write(args->line, args->format, &source);
}
