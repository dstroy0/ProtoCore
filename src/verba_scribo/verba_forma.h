/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file verba_forma.h
 * @brief Writes a format text and its arguments to a line. Each argument has a type tag from the call.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-03
 *
 * @note MMGR_LINE_FORMAT is a function-like macro. It puts a type tag on each argument at compile time through
 *       EMBED_FOR_EACH, and passes the list to mmgr_line_format through EMBED_CALL. No variable argument list exists
 *       at any point.
 * @note mmgr_line_format_words reads the argument words of a call that a compiled object made to a variadic name. The
 *       link sends that call here. The conversion specifiers of the format give the type of each word.
 * @note The conversion specifications are those of the C library: the flags - + space # 0, a field width, a
 *       precision, the length modifiers hh h l ll z j t L q, and the conversion specifiers d i u o x X c s p f F e E g
 *       G %. A field width or a precision of * takes an argument.
 * @note %n stores nothing. It takes its argument and writes no byte.
 * @note A conversion specifier that is not in the list goes out as its text, from the % to the specifier.
 */
#ifndef MMGR_VERBA_FORMA_H
#define MMGR_VERBA_FORMA_H

/** @addtogroup mod_verba
 *  @{ */

#include "mmgr.h"
#include "verba_scribo/verba_linea.h"

EMBED_BEGIN_DECLS

/**
 * @brief The type tag of an argument of a format.
 */
typedef enum
{
    VERBA_FORMA_TAG_SIGNED = 0,   /**< A signed integer, in signed_value. */
    VERBA_FORMA_TAG_UNSIGNED = 1, /**< An unsigned integer, in unsigned_value. */
    VERBA_FORMA_TAG_DOUBLE = 2,   /**< A floating-point value, in double_value. */
    VERBA_FORMA_TAG_ADDRESS = 3   /**< An address, in address. A text is an address. */
} VerbaFormaTag;

/**
 * @brief An argument of a format, with its type tag.
 *
 * @note A conversion that reads a type other than the type of the argument converts the value, as a cast does.
 */
typedef struct
{
    VerbaFormaTag tag; /**< The type tag. It tells the member of value that holds the argument. */
    union {
        int64_t signed_value;    /**< The value of a signed integer. */
        uint64_t unsigned_value; /**< The value of an unsigned integer. */
        double double_value;     /**< The value of a floating-point argument. */
        const void *address;     /**< The value of an address [BORROWS]. */
    } value;                     /**< The argument. */
} VerbaFormaArgument;

/**
 * @brief Arguments for the entries that write a format, where each entry reads only the members it needs.
 *
 * @note mmgr_line_format reads line, arguments and argument_count. mmgr_line_format_words reads line, format,
 *       argument_words and word_count.
 */
typedef struct
{
    VerbaLinea *const line; /**< The line [BORROWS]. */
    const VerbaFormaArgument *const
        arguments;               /**< The format as an address at arguments[0], then its arguments [BORROWS]. */
    const size_t argument_count; /**< Entries at arguments, the format included. */
    const char *const format;    /**< The terminated format of mmgr_line_format_words [BORROWS]. */
    const embed_word *const argument_words; /**< The argument words after the format, in register order [BORROWS]. */
    const size_t word_count;                /**< Words at argument_words. */
} VerbaFormaCfg;

/**
 * @brief Writes a format and its tagged arguments to a line.
 *
 * @param[in] args The line, the arguments and the argument count [BORROWS].
 * @return         Bytes of the whole output, as snprintf counts them. A line with no flush holds what fits.
 * @note A conversion past the last argument reads a value of zero.
 * @note An argument_count of zero, or an arguments[0] that is not an address, writes nothing and answers 0.
 */
EMBED_HOST_DEVICE size_t mmgr_line_format(const VerbaFormaCfg *args);

/**
 * @brief Writes a format to a line, with its arguments read from the argument words of a call.
 *
 * @param[in] args The line, the format, the argument words and the word count [BORROWS].
 * @return         Bytes of the whole output, as snprintf counts them. A line with no flush holds what fits.
 * @note A conversion of more bits than a word starts at a multiple of the words it takes. Xtensa, RISC-V ilp32 and
 *       the ARM procedure call standard pass a value of 64 bits so. A conversion of a double takes 64 bits.
 * @note A conversion past the last word reads a value of zero. A NULL format writes nothing and answers 0.
 * @warning The words must be the ones the call passed. A format that names more than the call passed reads the
 *          words of the frame of the caller that follow them.
 */
EMBED_HOST_DEVICE size_t mmgr_line_format_words(const VerbaFormaCfg *args);

/**
 * @brief Puts the signed tag on an integer.
 *
 * @param[in] value The value.
 * @return          The tagged argument.
 */
EMBED_HOST_DEVICE EMBED_INLINE VerbaFormaArgument mmgr_forma_signed_tag(int64_t value)
{
    VerbaFormaArgument argument = {VERBA_FORMA_TAG_SIGNED, {0}};

    argument.value.signed_value = value;
    return argument;
}

/**
 * @brief Puts the unsigned tag on an integer.
 *
 * @param[in] value The value.
 * @return          The tagged argument.
 */
EMBED_HOST_DEVICE EMBED_INLINE VerbaFormaArgument mmgr_forma_unsigned_tag(uint64_t value)
{
    VerbaFormaArgument argument = {VERBA_FORMA_TAG_UNSIGNED, {0}};

    argument.value.unsigned_value = value;
    return argument;
}

/**
 * @brief Puts the double tag on a floating-point value.
 *
 * @param[in] value The value.
 * @return          The tagged argument.
 */
EMBED_HOST_DEVICE EMBED_INLINE VerbaFormaArgument mmgr_forma_double_tag(double value)
{
    VerbaFormaArgument argument = {VERBA_FORMA_TAG_DOUBLE, {0}};

    argument.value.double_value = value;
    return argument;
}

/**
 * @brief Puts the address tag on an address.
 *
 * @param[in] value The address [BORROWS].
 * @return          The tagged argument.
 */
EMBED_HOST_DEVICE EMBED_INLINE VerbaFormaArgument mmgr_forma_address_tag(const void *value)
{
    VerbaFormaArgument argument = {VERBA_FORMA_TAG_ADDRESS, {0}};

    argument.value.address = value;
    return argument;
}

EMBED_END_DECLS

#if !defined(__cplusplus)
/**
 * @brief Puts the type tag on an argument through _Generic.
 *
 * @param[in] argument_ The argument. The macro evaluates it one time, because _Generic does not evaluate its
 *                      controlling expression.
 * @return              The tagged argument.
 * @note The tag of an integer type is its signedness. Plain char gets the signed tag. A floating-point type gets the
 *       double tag. Any other type gets the address tag, and so a text, a pointer and an array get it.
 */
#define MMGR_FORMA_ARGUMENT_TAG(argument_)                                                                             \
    _Generic((argument_),                                                                                              \
        _Bool: mmgr_forma_unsigned_tag,                                                                                \
        char: mmgr_forma_signed_tag,                                                                                   \
        signed char: mmgr_forma_signed_tag,                                                                            \
        short: mmgr_forma_signed_tag,                                                                                  \
        int: mmgr_forma_signed_tag,                                                                                    \
        long: mmgr_forma_signed_tag,                                                                                   \
        long long: mmgr_forma_signed_tag,                                                                              \
        unsigned char: mmgr_forma_unsigned_tag,                                                                        \
        unsigned short: mmgr_forma_unsigned_tag,                                                                       \
        unsigned int: mmgr_forma_unsigned_tag,                                                                         \
        unsigned long: mmgr_forma_unsigned_tag,                                                                        \
        unsigned long long: mmgr_forma_unsigned_tag,                                                                   \
        float: mmgr_forma_double_tag,                                                                                  \
        double: mmgr_forma_double_tag,                                                                                 \
        long double: mmgr_forma_double_tag,                                                                            \
        default: mmgr_forma_address_tag)(argument_)

/**
 * @brief Expands to the arguments and argument_count designators of a VerbaFormaCfg, for a format and its arguments.
 *
 * @param[in] ... The format, then at max twenty-three arguments. The macro evaluates each one time.
 * @note The format goes at the head of the list as an address. Thus a format with no arguments still gives a list of
 *       one. C11 accepts no empty list of variable arguments.
 * @note Each function-like macro over a format puts this fragment in its EMBED_CALL, after the designators of its
 *       own members.
 */
#define MMGR_FORMA_ARGUMENTS(...)                                                                                      \
    .arguments = (const VerbaFormaArgument[]){EMBED_FOR_EACH(MMGR_FORMA_ARGUMENT_TAG, __VA_ARGS__)},                   \
    .argument_count = (size_t)EMBED_NARG(__VA_ARGS__)

/**
 * @brief Writes a format and its arguments to a line. Each argument gets its type tag at compile time.
 *
 * @param[in,out] line_ The line [BORROWS].
 * @param[in]     ...   The format, then at max twenty-three arguments. The macro evaluates each one time.
 * @return              What mmgr_line_format answers.
 * @note C++ has no _Generic and no compound literal of an array. Thus a C++ unit gets no MMGR_LINE_FORMAT.
 */
#define MMGR_LINE_FORMAT(line_, ...)                                                                                   \
    EMBED_CALL(mmgr_line_format, VerbaFormaCfg, .line = (line_), MMGR_FORMA_ARGUMENTS(__VA_ARGS__))
#endif

/** @} */

#endif
