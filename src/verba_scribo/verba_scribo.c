/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file verba_scribo.c
 * @brief Text and number output into a caller's buffer, one field at a time.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note Every call takes the offset to write at and returns the offset past what it wrote, and so calls chain.
 * @note A call that will not fit returns args->cap, which every later call then sees as no room left.
 *       The two clip calls are the exception. They return the offset they started at. A later call
 *       can still write.
 * @note verba_finish stores the terminator and reports the length. Nothing before it terminates the
 *       buffer.
 */
#include "verba_scribo/verba_scribo.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "clz/clz.h"
#include "fractio/fractio.h"
#include "memoria_operor/memoria_operor.h"
#include "proximus_operor/proximus_operor.h"
#include "transformo/transformo.h"

/**
 * @brief Digit characters for bases up to sixteen, indexed by the digit value.
 *
 * @note Lower case, and so verba_hex and the \\u escapes in verba_json both write lower case characters.
 * @note EMBED_PASS_MEMORY gives each pass of nvcc its own copy of this table and of each table below it, and so a
 *       kernel reads them from device memory.
 */
static EMBED_PASS_MEMORY const char mmgr_hex_lower[] = "0123456789abcdef";

/**
 * @brief The character that follows a backslash for each control byte JSON gives a short escape.
 *
 * @note Only 8, 9, 10, 12 and 13 have one, which give \\b, \\t, \\n, \\f and \\r.
 * @note A zero entry sends that byte down verba_json's \\u00 path instead, and so every control byte has a path.
 */
static EMBED_PASS_MEMORY const char JSON_CTRL_ESC[32] = {0, 0, 0, 0, 0, 0, 0, 0, 'b', 't', 'n', 0, 'f', 'r', 0, 0,
                                                         0, 0, 0, 0, 0, 0, 0, 0, 0,   0,   0,   0, 0,   0,   0, 0};

/**
 * @brief Expands to 19u, the largest exponent of ten whose power still fits in a uint64_t.
 *
 * @note Bounds the loops that count digits, which stop once the index passes it.
 */
#define MMGR_VERBA_POW10_MAX 19u

/**
 * @brief Ten raised to 0 through 19, indexed by the exponent itself.
 *
 * @note The digit counters compare against these to find how many decimal digits a value needs.
 * @note verba_g and verba_fixed also use them as the scale for a given number of significant digits or decimals.
 */
static EMBED_PASS_MEMORY const uint64_t mmgr_verba_pow10[MMGR_VERBA_POW10_MAX + 1u] = {1ULL,
                                                                                       10ULL,
                                                                                       100ULL,
                                                                                       1000ULL,
                                                                                       10000ULL,
                                                                                       100000ULL,
                                                                                       1000000ULL,
                                                                                       10000000ULL,
                                                                                       100000000ULL,
                                                                                       1000000000ULL,
                                                                                       10000000000ULL,
                                                                                       100000000000ULL,
                                                                                       1000000000000ULL,
                                                                                       10000000000000ULL,
                                                                                       100000000000000ULL,
                                                                                       1000000000000000ULL,
                                                                                       10000000000000000ULL,
                                                                                       100000000000000000ULL,
                                                                                       1000000000000000000ULL,
                                                                                       10000000000000000000ULL};

/**
 * @brief Every two digit combination. A pair costs one table read and not two divides.
 *
 * @note 200 characters and a terminator. Indexed by twice the value, and so the pairs are
 *       a table and not a computation.
 */
static EMBED_PASS_MEMORY const char mmgr_verba_pairs[201] = "00010203040506070809"
                                                            "10111213141516171819"
                                                            "20212223242526272829"
                                                            "30313233343536373839"
                                                            "40414243444546474849"
                                                            "50515253545556575859"
                                                            "60616263646566676869"
                                                            "70717273747576777879"
                                                            "80818283848586878889"
                                                            "90919293949596979899";

/**
 * @brief Returns how many decimal digits value needs.
 *
 * @param[in] value Value to measure.
 * @return          1 through 20.
 * @note One leading zero count and one table compare, and so the cost does not rise with the digit count.
 *       A walk of mmgr_verba_pow10 instead costs 11 cycles a digit on an ESP32-S3 and 6 on an ESP32-C6,
 *       paid before the first digit. This measures at the bench's own floor on both.
 * @note log10 comes off log2 by a multiply by 1233 and a shift of twelve, which is 0.301025 against
 *       log10(2) = 0.30103. The estimate is exact or one low, and the compare corrects it.
 * @note clz.lead counts a 64-bit value whatever the machine word is, and so the bit index comes off 64.
 * @note The compare reads the forced-odd value, and so zero counts as one digit. No other input moves:
 *       every power of ten above one is even, and so a set low bit cannot cross a threshold.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_digits10(uint64_t value)
{
    // Explicit cast takes the iword the clz entry returns into a 32-bit unsigned. The or forces the
    // value non-zero so the count has a definition for every input. The width is 32 and not embed_word
    // because the multiply below reaches 78912, which does not fit a 16-bit word
    const uint32_t lead = (uint32_t)EMBED_CALL(clz.lead, ClzCfg, .val = (embed_u64)(value | 1u));
    const uint32_t bits = 64u - lead;
    const uint32_t est = (bits * 1233u) >> 12u;

    return (size_t)est + (((value | 1u) >= mmgr_verba_pow10[est]) ? 1u : 0u);
}

EMBED_STATIC_ASSERT(((64u * 1233u) >> 12u) <= MMGR_VERBA_POW10_MAX,
                    "verba_digits10 indexes mmgr_verba_pow10 with its estimate, which must stay inside it");

/**
 * @brief Expands to the multiplicative inverse of five in 64 bits, and so five times this is one.
 *
 * @note Divides a value already known to be a multiple of five, exactly and with no division: the
 *       product is the quotient outright.
 */
#define MMGR_VERBA_INV5 0xCCCCCCCCCCCCCCCDull

/**
 * @brief Expands to the largest 64-bit value divisible by five, over five.
 *
 * @note A value times MMGR_VERBA_INV5 lands at or below this exactly when five divides it. That
 *       makes the one product a divisibility test as well as a divider.
 */
#define MMGR_VERBA_FIFTH_MAX 0x3333333333333333ull

/**
 * @brief Divides value by a hundred without a divide instruction.
 *
 * @param[in] value Value to divide.
 * @return          value / 100.
 * @note 0x51EB851F over 2^37 is 1/100 to more precision than a 32-bit input can expose.
 * @note Written as a multiply and not left as `/ 100u` because the two targets disagree. The
 *       ESP32-S3's compiler picks its hardware divider, the slower of the two. The ESP32-C6 has
 *       no divider and picks the multiply anyway. The forced form costs the C6 nothing
 *       and measures 1.27x on the S3 at ten digits.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint32_t verba_div100(uint32_t value)
{
    // Explicit casts hold the whole product at the wide type, then take the quotient back once
    // the shift dropped the fractional half
    return (uint32_t)(((uint64_t)value * 0x51EB851FULL) >> 37u);
}

/**
 * @brief Expands to the ceiling of two to the ninetieth over ten to the eighth.
 *
 * @note The approximation only ever rounds up, and so the quotient it gives is exact while the error
 *       accumulated over the input stays under one unit. That holds to ten to the twentieth, which
 *       is past what a uint64_t can carry, and so it is exact for every value verba_cut8 can receive.
 */
#define MMGR_VERBA_CUT_MAGIC 0xABCC77118461CEFDull

/**
 * @brief Expands to what comes off the high word to finish the shift by ninety.
 */
#define MMGR_VERBA_CUT_SHIFT 26u

/**
 * @brief Divides value by ten to the eighth without a division.
 *
 * @param[in] value Value to cut.
 * @return          value / 100000000.
 * @note Written as a multiply for the same reason verba_div100 is, and the reason is sharper here.
 *       Neither target has a 64-bit divider at all, and so the division this replaces is a libgcc call.
 *       On an ESP32-S3 the division is 106 cycles against 44 for this.
 * @note The quotient lives above the sixty-fourth bit of the product, and so the code has to form the
 *       whole 128-bit product. Both halves of each operand stay at 32 bits so the four partial
 *       products are wide multiplies the part carries and not 64-bit ones.
 * @note Only the high word matters, and so the low half of the product sums for its carries and
 *       then drops.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t verba_cut8(uint64_t value)
{
    // Explicit casts hold each half at the 32 bits it carries, and so the products are wide ones
    const uint32_t value_lo = (uint32_t)value;
    const uint32_t value_hi = (uint32_t)(value >> 32);
    const uint32_t magic_lo = (uint32_t)MMGR_VERBA_CUT_MAGIC;
    const uint32_t magic_hi = (uint32_t)(MMGR_VERBA_CUT_MAGIC >> 32);

    const uint64_t p00 = (uint64_t)value_lo * magic_lo;
    const uint64_t p01 = (uint64_t)value_lo * magic_hi;
    const uint64_t p10 = (uint64_t)value_hi * magic_lo;
    const uint64_t p11 = (uint64_t)value_hi * magic_hi;
    const uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    const uint64_t high = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);

    return high >> MMGR_VERBA_CUT_SHIFT;
}

/**
 * @brief Writes digits characters of value at out, most significant first.
 *
 * @param[out] out    Where the digits go [BORROWS].
 * @param[in]  value  Value to write, which must need no more than digits characters.
 * @param[in]  digits How many to write, padding a shorter value with leading zeros.
 * @note Two digits an iteration off mmgr_verba_pairs. A pair costs one divide and not two.
 * @warning out must be writable for digits bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE void verba_emit10(char *out, uint32_t value, size_t digits)
{
    size_t index = digits;

    while (index >= 2u)
    {
        const uint32_t quotient = verba_div100(value);
        // The remainder comes from the quotient instead of a second division, and so the compiler
        // answers one division here and not two
        const uint32_t remainder = value - (quotient * 100u);

        index -= 2u;
        out[index] = mmgr_verba_pairs[remainder * 2u];
        out[index + 1u] = mmgr_verba_pairs[(remainder * 2u) + 1u];
        value = quotient;
    }
    if (index != 0u)
    {
        // Explicit cast narrows the sum into the char the buffer holds. value is a single digit here
        out[0] = (char)('0' + (uint32_t)value);
    }
}

/**
 * @brief Expands to 8u, the power of ten at which the cut of a 64-bit value runs to reach verba_emit10.
 *
 * @note Eight and not nine, so that a value of MMGR_G_MAX_SIG digits still leaves at max nine
 *       above the cut, the widest that fits the uint32_t verba_emit10 takes.
 */
#define MMGR_VERBA_CUT 8u

/**
 * @brief Writes digits characters of a 64-bit value at out, most significant first.
 *
 * @param[out] out    Where the digits go [BORROWS].
 * @param[in]  value  Value to write, which must need no more than digits characters.
 * @param[in]  digits How many to write, 1 through 20, padding a shorter value with leading zeros.
 * @note Cuts the value into pieces that each fit a uint32_t and passes every piece to verba_emit10,
 *       instead of a walk down a 64-bit divisor. Neither target has a 64-bit divider. A divisor
 *       walk is two libgcc calls for every digit. This is one for the whole run, or two past
 *       eighteen digits, and none at all for a value that already fits 32 bits.
 * @note Both tests are on what the value holds, not on the digit count the caller asks for. A value
 *       of ten digits still inside 32 bits takes no cut at all. A digit count raised by args->min
 *       only pads: verba_emit10 writes leading zeros once its value reaches zero. A branch on the
 *       digit count instead sends a ten digit uint32_t down the cut and costs verba_uint half again
 *       as much, 220 cycles to 332. That is the entirety of reason the test reads this way.
 * @note On an ESP32-S3 at 240 MHz a walk down the divisor costs 1189 cycles to this one's 94 at six
 *       digits, 3746 to 275 at seventeen. The cut takes verba_g to 1647 cycles there from 4551, and
 *       the same call on an ESP32-C6 to 1580 from 5258.
 * @warning out must be writable for digits bytes, and digits must be enough to hold value.
 */
EMBED_HOST_DEVICE EMBED_INLINE void verba_emit20(char *out, uint64_t value, size_t digits)
{
    if (value <= 0xFFFFFFFFU)
    {
        // Explicit cast narrows to the width verba_emit10 takes. The test above established it fits
        verba_emit10(out, (uint32_t)value, digits);
        return;
    }

    const uint64_t rest = verba_cut8(value);
    // The remainder comes from the quotient instead of a second division, and so nothing here
    // divides at all. One multiply gives the quotient and a second gives the remainder from it
    const uint32_t low = (uint32_t)(value - (rest * mmgr_verba_pow10[MMGR_VERBA_CUT]));

    if (rest <= 0xFFFFFFFFU)
    {
        verba_emit10(out, (uint32_t)rest, digits - MMGR_VERBA_CUT);
    }
    else
    {
        // A value this large leaves more than 32 bits above the cut, and so the cut runs a second time
        const uint64_t top = verba_cut8(rest);
        const uint32_t mid = (uint32_t)(rest - (top * mmgr_verba_pow10[MMGR_VERBA_CUT]));

        verba_emit10(out, (uint32_t)top, digits - (2u * MMGR_VERBA_CUT));
        verba_emit10(out + (digits - (2u * MMGR_VERBA_CUT)), mid, MMGR_VERBA_CUT);
    }
    verba_emit10(out + (digits - MMGR_VERBA_CUT), low, MMGR_VERBA_CUT);
}

/**
 * @brief Arguments for the verba backends.
 *
 * @note Mirrors VerbaCfg without its const qualifiers, then adds four members the float path passes between calls.
 * @note Each backend reads only the members its own documentation names. The rest stay zero in the
 *       literal.
 */
typedef struct
{
    char *out;           /**< Destination buffer [BORROWS]. */
    size_t cap;          /**< Bytes available in out. */
    size_t at;           /**< Offset to write at. */
    const char *text;    /**< Text to write [BORROWS]. */
    size_t text_len;     /**< Bytes of text, or the count of zeros verba_zeros writes. */
    char ch;             /**< Single character to write. */
    uint64_t val;        /**< Unsigned value to write. */
    int64_t sval;        /**< Signed value to write. */
    double real;         /**< Floating point value to write. */
    uint8_t base;        /**< Numeric base, 8, 10 or 16. */
    uint8_t min;         /**< Fewest digits to write, padding with leading zeros. */
    uint8_t columns;     /**< Fewest columns to fill, padding with leading spaces. */
    uint8_t sig;         /**< Significant digits verba_g retains. */
    uint8_t decimals;    /**< Digits after the point verba_fixed writes. */
    uint64_t mant;       /**< Digits verba_digits writes, as one integer. */
    embed_u64 bits;      /**< The double's bit pattern, passed between the float calls. */
    uint8_t digits;      /**< How many digits verba_digits takes from mant. */
    uint8_t point_after; /**< Digits verba_digits writes before the point; 0 writes no point. */
} VerbaCtx;

/**
 * @brief Returns whether want bytes fit at args->at with a byte still to spare.
 *
 * @param[in] args Buffer, capacity and the offset to write at [BORROWS].
 * @param[in] want Bytes the caller means to write.
 * @return         EMBED_TRUE when they fit and one byte remains.
 * @note The spare byte is the terminator verba_finish stores, and every test holds it back.
 * @note The args->at below args->cap test comes first, and so the subtraction that follows never wraps.
 * @note This is the only backend that takes a second argument instead of reading everything from the struct.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool verba_room(const VerbaCtx *args, size_t want)
{
    return (embed_bool)((args->at < args->cap) && (want <= ((args->cap - args->at) - 1u)));
}

/**
 * @brief Writes args->text_len bytes of args->text at args->at.
 *
 * @param[in] args Buffer, capacity, offset, text and its length [BORROWS].
 * @return         The offset past the text, or args->cap when it does not fit.
 * @note Writes nothing at all when it does not fit, instead of a partial write.
 * @note Copies through proxim.read. args->text needs no particular alignment.
 * @warning args->text must be readable for args->text_len bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_put_n(const VerbaCtx *args)
{
    if (!verba_room(args, args->text_len))
    {
        return args->cap;
    }

    EMBED_CALL(proxim.read, ProximusCfg, .dst = args->out + args->at, .at = args->text, .size = args->text_len);
    return args->at + args->text_len;
}

/**
 * @brief Writes the whole of args->text at args->at, and measures it first.
 *
 * @param[in] args Buffer, capacity, offset and the text [BORROWS].
 * @return         The offset past the text, or args->cap when it does not fit.
 * @note args->text_len when the caller knows it, and only otherwise a measure. A length settled before
 *       the build is one this has no reason to derive again, and max text passed here is a literal.
 * @note A text_len of 0 measures, the same answer an empty string gives either way.
 * @note Writes nothing when the text does not fit, since verba_put_n is all or nothing.
 * @warning args->text must not be NULL here, unlike in verba_put_clip, verba_xml and verba_json.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_put(const VerbaCtx *args)
{
    const size_t len = (args->text_len != 0u)
                           ? args->text_len
                           : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = args->text, .cap = args->cap);

    return EMBED_CALL(verba_put_n, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .text = args->text,
                      .text_len = len);
}

/**
 * @brief Writes as much of args->text as fits at args->at, and cuts it short and does not refuse.
 *
 * @param[in] args Buffer, capacity, offset and the text [BORROWS].
 * @return         The offset past the bytes written, which is args->at when nothing was.
 * @note Bounds cellul.len by the room left, and so the length measured is already the length that fits.
 * @note Returns args->at and not args->cap when it writes nothing. A later call can still write.
 * @note A NULL args->text writes nothing, where verba_put would pass the NULL on to cellul.len.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_put_clip(const VerbaCtx *args)
{
    if ((args->text == NULL) || (args->at >= args->cap))
    {
        return args->at;
    }

    const size_t room = (args->cap - args->at) - 1u;
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = args->text, .cap = room);

    EMBED_CALL(proxim.read, ProximusCfg, .dst = args->out + args->at, .at = args->text, .size = len);
    return args->at + len;
}

/**
 * @brief Writes args->ch at args->at.
 *
 * @param[in] args Buffer, capacity, offset and the character [BORROWS].
 * @return         args->at plus one, or args->cap when there is no room.
 * @note The basic step the escape and digit calls write through, one character at a time.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_ch(const VerbaCtx *args)
{
    if (!verba_room(args, 1u))
    {
        return args->cap;
    }

    args->out[args->at] = args->ch;
    return args->at + 1u;
}

/**
 * @brief Writes args->val in base ten at args->at, right aligned in at least args->columns columns.
 *
 * @param[in] args Buffer, capacity, offset, the value and the column count [BORROWS].
 * @return         The offset past the bytes written, which is args->at when there was no room.
 * @note Pads on the left with spaces, where verba_uint pads with leading zeros.
 * @note Takes args->columns as a floor. A value that needs more digits than that widens the field.
 * @note Writes the spaces first, then passes the digits to verba_emit20 at the offset past them.
 * @note The digit count comes off verba_digits10, and so it costs the same whatever the value is.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_u64_clip(const VerbaCtx *args)
{
    uint64_t value = args->val;
    const size_t digits = verba_digits10(value);
    const size_t width = (digits < args->columns) ? args->columns : digits;

    if (!verba_room(args, width))
    {
        return args->at;
    }

    const size_t pad = width - digits;

    // memor.set writes the spaces. A loop here is a loop that clang rewrites as a call to memset. Explicit cast
    // takes the space as the byte that memor.set writes
    EMBED_CALL(memor.set, MemoriaCfg, .dst = args->out + args->at, .bytes = pad, .val = (uint8_t)' ');

    // The digits go through the same cut every other entry here uses. A 64-bit divide and a modulo
    // per digit would be two libgcc calls a digit on both parts. On an ESP32-S3 at twenty digits in a
    // column of twenty four, the cut is 517 cycles to 708 for the divide
    verba_emit20(args->out + args->at + pad, value, digits);
    return args->at + width;
}

/**
 * @brief Writes args->val in base args->base at args->at, in at least args->min digits.
 *
 * @param[in] args Buffer, capacity, offset, the value, the base and the least digit count [BORROWS].
 * @return         The offset past the digits, or args->cap when they do not fit.
 * @note Base 16 and base 8 count by shifts. Every other base counts off its leading zeros.
 * @note Every base ten value goes to verba_emit20, whatever its width: it cuts the value into pieces
 *       that fit a uint32_t and writes each two digits an iteration. A value inside 32 bits reaches
 *       the same pair walk it always did, without a width test here to send it there.
 * @note The raise of the count to args->min before the room test is what pads the result with leading zeros.
 * @warning Any args->base other than 8 or 16 comes out in base ten, whatever value it holds.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_uint(const VerbaCtx *args)
{
    uint64_t value = args->val;
    const embed_word octal_bits = (args->base == 8) ? 3U : 0U;
    const embed_word bits_per_digit = (args->base == 16) ? 4U : octal_bits;
    const embed_bool power_of_two = bits_per_digit != 0;
    const uint64_t digit_mask = power_of_two ? ((1ULL << bits_per_digit) - 1U) : 0U;

    embed_word digits = 1;
    if (power_of_two)
    {
        uint64_t probe = value;

        while ((probe >>= bits_per_digit) != 0)
        {
            digits++;
        }
    }
    else
    {
        // Explicit cast narrows the count into the word the walks below index with. It is at max 20
        digits = (embed_word)verba_digits10(value);
    }

    if (digits < args->min)
    {
        digits = args->min;
    }
    if (!verba_room(args, digits))
    {
        return args->cap;
    }

    if (power_of_two)
    {
        for (embed_word index = digits; index-- > 0;)
        {
            args->out[args->at + index] = mmgr_hex_lower[value & digit_mask];
            value >>= bits_per_digit;
        }
    }
    else
    {
        verba_emit20(args->out + args->at, value, digits);
    }
    return args->at + digits;
}

/**
 * @brief Writes args->sval in base ten at args->at, with a leading minus when it is negative.
 *
 * @param[in] args Buffer, capacity, offset and the signed value [BORROWS].
 * @return         The offset past the digits, or args->cap when they do not fit.
 * @note Writes the sign through verba_ch, then passes the magnitude to verba_uint at base ten.
 * @note The magnitude is -(value + 1) plus one, which stays in range for the max negative value.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_i64(const VerbaCtx *args)
{
    const int64_t value = args->sval;
    size_t at = args->at;

    if (value < 0)
    {
        at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = '-');
    }
    return EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = at,
                      .val = (value < 0) ? ((uint64_t)(-(value + 1)) + 1U) : (uint64_t)value, .base = 10u, .min = 1u);
}

/**
 * @brief Writes args->text_len zero characters at args->at.
 *
 * @param[in] args Buffer, capacity, offset and the count in text_len [BORROWS].
 * @return         The offset past the zeros, or args->cap once one of them did not fit.
 * @note Takes the count from text_len and not a count member of its own.
 * @note verba_g uses this for the run of zeros on either side of a point.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_zeros(const VerbaCtx *args)
{
    const size_t want = args->text_len;

    // One room test for the whole run and not one a zero. verba_ch tests before every store, and
    // the count is before the first. A test per zero would ask the same question as many times
    // as there were zeros to write
    if (!verba_room(args, want))
    {
        return args->cap;
    }

    char *const to = args->out + args->at;

    // memor.set writes the zeros. A loop here is a loop that clang rewrites as a call to memset. Explicit cast
    // takes the digit as the byte that memor.set writes
    EMBED_CALL(memor.set, MemoriaCfg, .dst = to, .bytes = want, .val = (uint8_t)'0');
    return args->at + want;
}

/**
 * @brief Writes args->text at args->at, with the four characters XML gives entities replaced.
 *
 * @param[in] args Buffer, capacity, offset and the text [BORROWS].
 * @return         The offset past the bytes written, which is args->at for a NULL args->text.
 * @note Replaces &amp; with &amp;amp;, &lt; with &amp;lt;, &gt; with &amp;gt; and the double quote with &amp;quot;.
 * @note The apostrophe stays as it is, and so this suits element text and double quoted attributes.
 * @note Walks to the terminator. Its own terminator bounds args->text, not args->cap.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_xml(const VerbaCtx *args)
{
    size_t at = args->at;

    if (args->text == NULL)
    {
        return at;
    }

    for (const char *cursor = args->text; *cursor; cursor++)
    {
        const char *rep = NULL;

        switch (*cursor)
        {
        case '&':
            rep = "&amp;";
            break;
        case '<':
            rep = "&lt;";
            break;
        case '>':
            rep = "&gt;";
            break;
        case '"':
            rep = "&quot;";
            break;
        default:
            break;
        }

        if (rep != NULL)
        {
            at = EMBED_CALL(verba_put, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .text = rep);
        }
        else
        {
            at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = *cursor);
        }
    }
    return at;
}

/**
 * @brief Writes args->text at args->at as a quoted JSON string, with the escapes JSON requires.
 *
 * @param[in] args Buffer, capacity, offset and the text [BORROWS].
 * @return         The offset past the end quote, or args->cap once something did not fit.
 * @note Writes the two quote marks itself, and so the result is a complete JSON string.
 * @note The double quote and the backslash escape as themselves. The five control bytes in
 *       JSON_CTRL_ESC take a character.
 * @note Every other byte below 0x20 comes out as \\u00 and two lower case hexadecimal digits.
 * @note A NULL args->text writes an empty pair of quotes, where verba_xml writes nothing at all.
 * @note Walks to the terminator. Its own terminator bounds args->text, not args->cap.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_json(const VerbaCtx *args)
{
    const char *const src = (args->text != NULL) ? args->text : "";
    size_t at = EMBED_CALL(verba_put, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .text = "\"");

    for (const char *cursor = src; *cursor; cursor++)
    {
        const uint8_t ch = (uint8_t)*cursor;
        const char two = ((ch == '"') || (ch == '\\')) ? (char)ch : ((ch < 0x20U) ? JSON_CTRL_ESC[ch] : 0);

        if (two != 0)
        {
            at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = '\\');
            at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = two);
        }
        else if (ch < 0x20U)
        {
            at = EMBED_CALL(verba_put, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .text = "\\u00");
            at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at,
                            .ch = mmgr_hex_lower[(ch >> 4) & 0xFU]);
            at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at,
                            .ch = mmgr_hex_lower[ch & 0xFU]);
        }
        else
        {
            at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = (char)ch);
        }
    }
    return EMBED_CALL(verba_put, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .text = "\"");
}

/**
 * @brief Writes args->mant as args->digits characters, with a point after args->point_after of them.
 *
 * @param[in] args Buffer, capacity, offset, the digits and where the point goes [BORROWS].
 * @return         The offset past the last digit, or args->cap when the run does not fit.
 * @note The width is before any write: the caller gives the digit count, and the point is one
 *       more byte at a given index. So one room test covers the whole run and not one a character,
 *       and a run that does not fit writes nothing at all.
 * @note verba_emit20 writes into the destination itself and not into a temporary buffer with a copy
 *       out afterwards. With no point it writes where the digits belong. With one it writes a byte
 *       along and only the digits ahead of the point move back over it.
 * @note A args->point_after of 0 writes no point, since the point is only inserted at a non-zero index.
 * @warning args->digits must be 1 through 20.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_digits(const VerbaCtx *args)
{
    // A point goes only at a non-zero index inside the run. So whether there is one and how wide the
    // whole thing is both are before a byte moves, and one test covers all of it
    const embed_bool has_point = (embed_bool)((args->point_after != 0u) && (args->point_after < args->digits));
    const size_t width = (size_t)args->digits + (has_point ? 1u : 0u);

    if (!verba_room(args, width))
    {
        return args->cap;
    }

    if (!has_point)
    {
        verba_emit20(args->out + args->at, args->mant, args->digits);
        return args->at + (size_t)args->digits;
    }

    // The digits go one byte along so the point has somewhere to go, and only those ahead of
    // it move back over it. For the exponential form that is one byte and not the whole run.
    verba_emit20(args->out + args->at + 1u, args->mant, args->digits);

    const size_t lead = (size_t)args->point_after;

    // memor.move_down takes the digits one byte down, since the destination is below the source. A loop here is a
    // loop that clang rewrites as a call to memmove
    EMBED_CALL(memor.move_down, MemoriaCfg, .dst = args->out + args->at, .src = args->out + args->at + 1u,
               .bytes = lead);

    args->out[args->at + lead] = '.';
    return args->at + width;
}

/**
 * @brief Returns the bit pattern of args->real.
 *
 * @param[in] args The double to take apart [BORROWS].
 * @return         What fract.to_bits reported for args->real.
 * @note The only one of the four float helpers that reads args->real. The other three read args->bits.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_u64 verba_bits(const VerbaCtx *args)
{
    return EMBED_CALL(fract.to_bits, FractioCfg, .val = args->real);
}

/**
 * @brief Returns the biased exponent field of args->bits.
 *
 * @param[in] args The bit pattern to read [BORROWS].
 * @return         What fract.exp reported for args->bits.
 * @note A value of MMGR_DBL_EXP_ALL marks an infinity or a NaN, and that is how the float calls test for one.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_u64 verba_exp(const VerbaCtx *args)
{
    return EMBED_CALL(fract.exp, FractioCfg, .bits = args->bits);
}

/**
 * @brief Returns the stored mantissa field of args->bits.
 *
 * @param[in] args The bit pattern to read [BORROWS].
 * @return         What fract.mant reported for args->bits.
 * @note The implied leading bit is absent, and so the float calls put it back when the exponent is non-zero.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_u64 verba_mant(const VerbaCtx *args)
{
    return EMBED_CALL(fract.mant, FractioCfg, .bits = args->bits);
}

/**
 * @brief Returns the sign field of args->bits.
 *
 * @param[in] args The bit pattern to read [BORROWS].
 * @return         What fract.sign reported for args->bits, non-zero when the value is negative.
 * @note Reads the bit instead of a compare against zero. A negative zero reports as negative.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_u64 verba_sign(const VerbaCtx *args)
{
    return EMBED_CALL(fract.sign, FractioCfg, .bits = args->bits);
}

/**
 * @brief Writes nan or inf at args->at, for a value whose exponent field is all ones.
 *
 * @param[in] args Buffer, capacity, offset and the bit pattern [BORROWS].
 * @return         The offset past the bytes written, or args->cap when it did not fit.
 * @note A non-zero mantissa gives nan, written without a sign whatever the sign bit holds.
 * @note A zero mantissa gives inf, with a leading minus when the sign bit holds.
 * @note Both are lower case and unquoted, and so neither is valid JSON on its own.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_non_finite(const VerbaCtx *args)
{
    if (EMBED_CALL(verba_mant, VerbaCtx, .bits = args->bits) != 0U)
    {
        return EMBED_CALL(verba_put, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .text = "nan");
    }

    size_t at = args->at;

    if (EMBED_CALL(verba_sign, VerbaCtx, .bits = args->bits) != 0U)
    {
        at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = '-');
    }
    return EMBED_CALL(verba_put, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .text = "inf");
}

/**
 * @brief Drops trailing zeros from a mantissa of a given digit count.
 *
 * @param[in,out] mant   The digits, as one value [BORROWS].
 * @param[in]     digits How many digits it holds.
 * @return                How many digits it holds once the zeros go, at least one.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint8_t verba_g_trim(embed_u64 *mant, uint8_t digits)
{
    uint8_t left = digits;

    // Ten is two times five, and the low bit answers the two before any multiply
    while ((left > 1u) && ((*mant & 1u) == 0u))
    {
        const embed_u64 fifth = (*mant >> 1) * MMGR_VERBA_INV5;

        // The product is the divisibility test and the quotient at once. At or below the bound five
        // divided the value, and the product is what a division by ten would give
        if (fifth > MMGR_VERBA_FIFTH_MAX)
        {
            return left;
        }
        *mant = fifth;
        left--;
    }
    return left;
}

/**
 * @brief Writes args->real at args->at in the shorter of a plain or an exponential form, to args->sig digits.
 *
 * @param[in] args Buffer, capacity, offset, the value and the significant digit count [BORROWS].
 * @return         The offset past the bytes written, or args->cap once something did not fit.
 * @note A args->sig of 0 counts as 1, and anything above MMGR_G_MAX_SIG stops there.
 * @note An exponent field of all ones goes to verba_non_finite, and a zero value writes a single 0.
 * @note The first estimate of the decimal exponent is the binary one times 78913, shifted right 18. That
 *       is 0.30102997, below log10(2), and so it never lands above the true exponent. Each pass of
 *       muto.scale_to_u64 that reaches the limit corrects it up by one.
 * @note The trailing zeros come off the digits before the choice of any of the four forms.
 * @note The four forms are exponential, digits with trailing zeros, digits with the point inside, and 0. with
 *       leading zeros. Where the decimal exponent falls against the digit count picks one.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_g(const VerbaCtx *args)
{
    const embed_u64 bits = verba_bits(args);
    // Read once and used twice. The class test here and the scale below ask the same question of
    // the same bits, and the answer cannot change between them
    const embed_u64 biased_exp = EMBED_CALL(verba_exp, VerbaCtx, .bits = bits);

    if (biased_exp == MMGR_DBL_EXP_ALL)
    {
        return EMBED_CALL(verba_non_finite, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .bits = bits);
    }

    uint8_t sig = (args->sig == 0) ? 1u : args->sig;
    if (sig > MMGR_G_MAX_SIG)
    {
        sig = MMGR_G_MAX_SIG;
    }

    size_t at = args->at;

    if (EMBED_CALL(verba_sign, VerbaCtx, .bits = bits) != 0U)
    {
        at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = '-');
    }

    embed_u64 mantissa = EMBED_CALL(verba_mant, VerbaCtx, .bits = bits);

    if ((biased_exp == 0U) && (mantissa == 0U))
    {
        return EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = '0');
    }

    embed_iword scale = 1 - MMGR_DBL_BIAS - (embed_iword)MMGR_DBL_MANT_BITS;
    if (biased_exp != 0U)
    {
        mantissa |= 1ULL << MMGR_DBL_MANT_BITS;
        scale = (embed_iword)(biased_exp - MMGR_DBL_BIAS - MMGR_DBL_MANT_BITS);
    }

    const embed_u64 limit = mmgr_verba_pow10[sig];

    embed_iword exponent =
        (embed_iword)(((embed_i64)(63 - EMBED_CALL(clz.lead, ClzCfg, .val = mantissa) + scale) * 78913) >> 18);
    embed_iword cursor = (embed_iword)((embed_iword)sig - 1 - exponent);
    embed_u64 mant = EMBED_CALL(muto.scale_to_u64, TransformoCfg, .mant = &mantissa, .e2 = scale, .ex = cursor);

    while (mant >= limit)
    {
        exponent++;
        cursor--;
        mant = EMBED_CALL(muto.scale_to_u64, TransformoCfg, .mant = &mantissa, .e2 = scale, .ex = cursor);
    }

    const uint8_t digits = verba_g_trim(&mant, sig);

    if ((exponent < -4) || (exponent >= (embed_i32)sig))
    {
        at = EMBED_CALL(verba_digits, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .mant = mant,
                        .digits = digits, .point_after = 1u);
        at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = 'e');
        at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at,
                        .ch = (exponent < 0) ? '-' : '+');
        return EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = at,
                          .val = (uint64_t)((exponent < 0) ? -exponent : exponent), .base = 10u, .min = 2u);
    }
    if (exponent >= ((embed_i32)digits - 1))
    {
        at = EMBED_CALL(verba_digits, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .mant = mant,
                        .digits = digits, .point_after = 0u);
        return EMBED_CALL(verba_zeros, VerbaCtx, .out = args->out, .cap = args->cap, .at = at,
                          .text_len = (size_t)(exponent - (embed_i32)digits + 1));
    }
    if (exponent >= 0)
    {
        return EMBED_CALL(verba_digits, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .mant = mant,
                          .digits = digits, .point_after = (uint8_t)(exponent + 1));
    }

    at = EMBED_CALL(verba_put, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .text = "0.");
    at = EMBED_CALL(verba_zeros, VerbaCtx, .out = args->out, .cap = args->cap, .at = at,
                    .text_len = (size_t)(-exponent - 1));
    return EMBED_CALL(verba_digits, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .mant = mant,
                      .digits = digits, .point_after = 0u);
}

/**
 * @brief Writes args->real at args->at with exactly args->decimals digits after the point.
 *
 * @param[in] args Buffer, capacity, offset, the value and the decimal count [BORROWS].
 * @return         The offset past the bytes written, or args->cap once something did not fit.
 * @note An exponent field of all ones goes to verba_non_finite. The sign comes before anything
 *       else.
 * @note A magnitude too large for 64 bits of integer part falls back to verba_g at ten significant digits.
 * @note args->decimals stops at MMGR_FIXED_MAX_DECIMALS, and a value of 0 writes no point at all.
 * @note muto.scale_to_u64 rounds the fraction, and a half goes up. The sign comes ahead of the
 *       magnitude. A negative half goes up in magnitude and away from zero.
 * @note A fraction that rounds up to the whole scale carries into the integer part and comes out as zeros.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_fixed(const VerbaCtx *args)
{
    const embed_u64 bits = verba_bits(args);
    const embed_u64 biased_exp = EMBED_CALL(verba_exp, VerbaCtx, .bits = bits);

    if (biased_exp == MMGR_DBL_EXP_ALL)
    {
        return EMBED_CALL(verba_non_finite, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .bits = bits);
    }

    double value = args->real;
    size_t at = args->at;

    if (EMBED_CALL(verba_sign, VerbaCtx, .bits = bits) != 0U)
    {
        at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = '-');
        value = -value;
    }

    if (biased_exp >= (MMGR_DBL_BIAS + 64))
    {
        return EMBED_CALL(verba_g, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .real = value, .sig = 10u);
    }

    uint8_t decimals = args->decimals;
    if (decimals > MMGR_FIXED_MAX_DECIMALS)
    {
        decimals = MMGR_FIXED_MAX_DECIMALS;
    }

    const embed_u64 scale = mmgr_verba_pow10[decimals];

    embed_u64 mant = EMBED_CALL(verba_mant, VerbaCtx, .bits = bits);
    embed_iword exp2 = 1 - MMGR_DBL_BIAS - (embed_iword)MMGR_DBL_MANT_BITS;

    if (biased_exp != 0U)
    {
        mant |= 1ULL << MMGR_DBL_MANT_BITS;
        exp2 = (embed_iword)(biased_exp - MMGR_DBL_BIAS - MMGR_DBL_MANT_BITS);
    }

    embed_u64 int_part = 0U;
    embed_u64 rem = 0U;

    if (exp2 >= 0)
    {
        int_part = mant << (embed_word)exp2;
    }
    else
    {
        const embed_word shift = (embed_word)(-exp2);

        if (shift < 64U)
        {
            int_part = mant >> shift;
            rem = mant - (int_part << shift);
        }
        else
        {
            rem = mant;
        }
    }

    embed_u64 frac =
        EMBED_CALL(muto.scale_to_u64, TransformoCfg, .mant = &rem, .e2 = exp2, .ex = (embed_iword)decimals);

    if (frac >= scale)
    {
        int_part++;
        frac = 0U;
    }

    at = EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .val = int_part, .base = 10u,
                    .min = 1u);

    if (decimals != 0u)
    {
        at = EMBED_CALL(verba_ch, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .ch = '.');
        at = EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = at, .val = frac, .base = 10u,
                        .min = decimals);
    }
    return at;
}

/**
 * @brief Stores the terminator at args->at and reports the length.
 *
 * @param[in] args Buffer, capacity and the offset reached [BORROWS].
 * @return         args->at, or 0 when args->at already reached args->cap.
 * @note This is the only call that writes a terminator. A buffer is not a string until this runs.
 * @note A return of 0 covers both an empty result and one that ran out of room. verba_ok tells them
 *       apart.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_finish(const VerbaCtx *args)
{
    if (args->at >= args->cap)
    {
        return 0;
    }
    args->out[args->at] = '\0';
    return args->at;
}

/**
 * @brief Returns whether args->at is still below args->cap.
 *
 * @param[in] args Capacity and the offset reached [BORROWS].
 * @return         EMBED_TRUE while there is still room, EMBED_FALSE once a call returned args->cap.
 * @note Reads neither args->out nor any value member, and so it touches no memory.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool verba_ok(const VerbaCtx *args)
{
    return (embed_bool)(args->at < args->cap);
}

/**
 * @brief Writes args->val in base ten, in at least args->min digits.
 *
 * @param[in] args Buffer, capacity, offset, the value and the least digit count [BORROWS].
 * @return         The offset past the digits, or args->cap when they do not fit.
 * @note Fixes the base at ten and forwards args->min, as separates it from verba_u32.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_u32w(const VerbaCtx *args)
{
    return EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
                      .base = 10u, .min = args->min);
}

/**
 * @brief Writes args->val in base sixteen, in at least args->min digits.
 *
 * @param[in] args Buffer, capacity, offset, the value and the least digit count [BORROWS].
 * @return         The offset past the digits, or args->cap when they do not fit.
 * @note Fixes the base at sixteen, and so the digits come out lower case.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_hex(const VerbaCtx *args)
{
    return EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
                      .base = 16u, .min = args->min);
}

/**
 * @brief Writes args->val in base ten, with no padding.
 *
 * @param[in] args Buffer, capacity, offset and the value [BORROWS].
 * @return         The offset past the digits, or args->cap when they do not fit.
 * @note Fixes both the base at ten and the least digit count at one. args->min and args->base take no part.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_u32(const VerbaCtx *args)
{
    return EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
                      .base = 10u, .min = 1u);
}

/**
 * @brief Writes args->val in base ten, with no padding.
 *
 * @param[in] args Buffer, capacity, offset and the value [BORROWS].
 * @return         The offset past the digits, or args->cap when they do not fit.
 * @note The same walk as verba_u32, since args->val is 64 bits either way. Both names exist to let a caller
 *       read the width it means at the call.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t verba_u64(const VerbaCtx *args)
{
    return EMBED_CALL(verba_uint, VerbaCtx, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
                      .base = 10u, .min = 1u);
}

/**
 * @brief Returns whether args->real has its sign bit set.
 *
 * @param[in] args The value to test, as args->real [BORROWS].
 * @return         EMBED_TRUE when the sign bit holds.
 * @note Reads the bit instead of a compare against zero. A negative zero returns EMBED_TRUE.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool verba_sign_bit(const VerbaCtx *args)
{
    // Explicit cast narrows the bit test into the embed_bool container
    return (embed_bool)(EMBED_CALL(verba_sign, VerbaCtx,
                                   .bits = EMBED_CALL(fract.to_bits, FractioCfg, .val = args->real)) != 0U);
}

/**
 * @brief Returns whether args->real is an infinity.
 *
 * @param[in] args The value to test, as args->real [BORROWS].
 * @return         EMBED_TRUE for either infinity.
 * @note Wants the exponent field all ones and the mantissa zero, where verba_is_nan wants it non-zero.
 * @note Says nothing about the sign. A negative infinity returns EMBED_TRUE too.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool verba_is_inf(const VerbaCtx *args)
{
    const embed_u64 bits = EMBED_CALL(fract.to_bits, FractioCfg, .val = args->real);

    // Explicit cast narrows the combined test into the embed_bool container
    return (embed_bool)((EMBED_CALL(verba_exp, VerbaCtx, .bits = bits) == MMGR_DBL_EXP_ALL) &&
                        (EMBED_CALL(verba_mant, VerbaCtx, .bits = bits) == 0U));
}

/**
 * @brief Returns whether args->real is a NaN.
 *
 * @param[in] args The value to test, as args->real [BORROWS].
 * @return         EMBED_TRUE for any NaN.
 * @note Wants the exponent field all ones and the mantissa non-zero, where verba_is_inf wants it zero.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool verba_is_nan(const VerbaCtx *args)
{
    const embed_u64 bits = EMBED_CALL(fract.to_bits, FractioCfg, .val = args->real);

    // Explicit cast narrows the combined test into the embed_bool container
    return (embed_bool)((EMBED_CALL(verba_exp, VerbaCtx, .bits = bits) == MMGR_DBL_EXP_ALL) &&
                        (EMBED_CALL(verba_mant, VerbaCtx, .bits = bits) != 0U));
}

/**
 * @brief Binds this module's four fixed arguments to EMBED_ENTRY.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] CfgType_    The argument pack this entry's table carries.
 * @param[in] name_       Name after the mmgr_verba_ and verba_ prefixes, which the two share.
 * @param[in] ...         Initializers for the VerbaCtx literal, written through args.
 */
#define VERBA_ENTRY(ReturnType_, CfgType_, name_, ...)                                                                 \
    EMBED_ENTRY(mmgr_verba_, verba_, VerbaCtx, CfgType_, ReturnType_, name_, __VA_ARGS__)

/**
 * @brief The public surface, one line per entry point.
 *
 * @note The declaration of each in verba_scribo.h describes it.
 * @note The fields each line forwards are the ones that entry reads, and EMBED_CALL zeroes the rest.
 *       The line ok forwards cap and at alone, and so it touches no memory, and the three classifiers
 *       forward real.
 * @note uint is the only entry that forwards args->base. The lines u32w, hex, u32 and u64 each fix a
 *       base of their own in the backend above and not at the call.
 */
VERBA_ENTRY(size_t, VerbaTextusCfg, put_n, .out = args->out, .cap = args->cap, .at = args->at, .text = args->text,
            .text_len = args->text_len)
VERBA_ENTRY(size_t, VerbaTextusCfg, put, .out = args->out, .cap = args->cap, .at = args->at, .text = args->text,
            .text_len = args->text_len)
VERBA_ENTRY(size_t, VerbaTextusCfg, put_clip, .out = args->out, .cap = args->cap, .at = args->at, .text = args->text)
VERBA_ENTRY(size_t, VerbaTextusCfg, xml, .out = args->out, .cap = args->cap, .at = args->at, .text = args->text)
VERBA_ENTRY(size_t, VerbaTextusCfg, json, .out = args->out, .cap = args->cap, .at = args->at, .text = args->text)
VERBA_ENTRY(size_t, VerbaLitteraCfg, ch, .out = args->out, .cap = args->cap, .at = args->at, .ch = args->ch)
VERBA_ENTRY(size_t, VerbaNumerusCfg, u64_clip, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
            .columns = args->columns)
VERBA_ENTRY(size_t, VerbaNumerusCfg, uint, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
            .base = args->base, .min = args->min)
VERBA_ENTRY(size_t, VerbaNumerusCfg, u32w, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
            .min = args->min)
VERBA_ENTRY(size_t, VerbaNumerusCfg, hex, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val,
            .min = args->min)
VERBA_ENTRY(size_t, VerbaNumerusCfg, u32, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val)
VERBA_ENTRY(size_t, VerbaNumerusCfg, u64, .out = args->out, .cap = args->cap, .at = args->at, .val = args->val)
VERBA_ENTRY(size_t, VerbaNumerusCfg, i64, .out = args->out, .cap = args->cap, .at = args->at, .sval = args->sval)
VERBA_ENTRY(size_t, VerbaFractioCfg, g, .out = args->out, .cap = args->cap, .at = args->at, .real = args->real,
            .sig = args->sig)
VERBA_ENTRY(size_t, VerbaFractioCfg, fixed, .out = args->out, .cap = args->cap, .at = args->at, .real = args->real,
            .decimals = args->decimals)
VERBA_ENTRY(size_t, VerbaFinisCfg, finish, .out = args->out, .cap = args->cap, .at = args->at)
VERBA_ENTRY(embed_bool, VerbaFinisCfg, ok, .cap = args->cap, .at = args->at)
VERBA_ENTRY(embed_bool, VerbaFractioCfg, sign_bit, .real = args->real)
VERBA_ENTRY(embed_bool, VerbaFractioCfg, is_inf, .real = args->real)
VERBA_ENTRY(embed_bool, VerbaFractioCfg, is_nan, .real = args->real)
