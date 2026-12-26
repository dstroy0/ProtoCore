// orior - ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
// arith.c: the arithmetic of arith.h on a double's bits, each function one body the whole program shares
#include "arith.h"

// a double's bits: the sign, the exponent's field and width, the mantissa's bits and the bias
#define ARITH_SIGN (1ULL << 63u)
#define ARITH_EXPONENT_MASK 0x7FFULL
#define ARITH_MANTISSA_BITS 52u
#define ARITH_BIAS 1023LL

// the value and its bits over one storage
typedef union {
    double value;
    embed_u64 bits;
} ArithBits;

embed_u64 arith_bits(double value)
{
    ArithBits both;
    both.value = value;
    return both.bits;
}

double arith_value(embed_u64 bits)
{
    ArithBits both;
    both.bits = bits;
    return both.value;
}

embed_i64 arith_exponent(double value)
{
    // Explicit cast reads the eleven bits as the signed exponent they are a biased form of
    return (embed_i64)((arith_bits(value) >> ARITH_MANTISSA_BITS) & ARITH_EXPONENT_MASK) - ARITH_BIAS;
}

int arith_finite(double value)
{
    return ((arith_bits(value) >> ARITH_MANTISSA_BITS) & ARITH_EXPONENT_MASK) != ARITH_EXPONENT_MASK;
}

double arith_abs(double value)
{
    return arith_value(arith_bits(value) & ~ARITH_SIGN);
}

int arith_sign_bit(double value)
{
    return (arith_bits(value) & ARITH_SIGN) != 0ULL;
}

double arith_copysign(double magnitude, double sign)
{
    return arith_value((arith_bits(magnitude) & ~ARITH_SIGN) | (arith_bits(sign) & ARITH_SIGN));
}

double arith_infinity(void)
{
    // the exponent all ones and the fraction clear
    return arith_value(0x7FF0000000000000ULL);
}

double arith_nan(void)
{
    // the exponent all ones and the top bit of the fraction set
    return arith_value(0x7FF8000000000000ULL);
}

double arith_whole(double value)
{
    const embed_i64 exponent = arith_exponent(value);
    if (exponent >= (embed_i64)ARITH_MANTISSA_BITS)
    {
        return value;
    }
    if (exponent < 0LL)
    {
        return arith_value(arith_bits(value) & ARITH_SIGN);
    }
    // Explicit cast widens the exponent, 0 through 51 here, to the shift's unsigned count
    const embed_u64 fraction = (1ULL << (ARITH_MANTISSA_BITS - (embed_u64)exponent)) - 1ULL;
    return arith_value(arith_bits(value) & ~fraction);
}

double arith_floor(double value)
{
    const double whole = arith_whole(value);
    return (whole > value) ? whole - 1.0 : whole;
}

double arith_ceil(double value)
{
    const double whole = arith_whole(value);
    return (whole < value) ? whole + 1.0 : whole;
}

double arith_round(double value)
{
    const double whole = arith_whole(value);
    const double left = value - whole;
    if (left >= 0.5)
    {
        return whole + 1.0;
    }
    if (left <= -0.5)
    {
        return whole - 1.0;
    }
    return whole;
}

double arith_round_even(double value)
{
    const double whole = arith_whole(value);
    // the fraction of a double is exact, as it holds no more bits than the double
    const double left = arith_abs(value - whole);
    if (left < 0.5)
    {
        return whole;
    }
    const double away = whole + arith_copysign(1.0, value);
    if (left > 0.5)
    {
        return away;
    }
    // a half: the whole part where half of it is whole, as it is even, else the next whole value
    const double half = whole * 0.5;
    return (arith_whole(half) == half) ? whole : away;
}

// The split of Veltkamp: `value` as a high part of 26 bits and the low part, whose sum is `value` exactly. The
// factor is 2^27 + 1
static void arith_split(double value, double *high, double *low)
{
    const double scaled = value * 134217729.0;
    *high = scaled - (scaled - value);
    *low = value - *high;
}

double arith_product_error(double one, double other)
{
#if defined(__clang__)
    // a fused multiply and add of the compiler changes the sums of the parts, which must each round alone
#pragma STDC FP_CONTRACT OFF
#endif
    const double product = one * other;
    double one_high = 0.0;
    double one_low = 0.0;
    double other_high = 0.0;
    double other_low = 0.0;
    arith_split(one, &one_high, &one_low);
    arith_split(other, &other_high, &other_low);
    // each product of two parts is exact, and each sum of the product of Dekker is exact
    return (((one_high * other_high) - product) + (one_high * other_low) + (one_low * other_high)) +
           (one_low * other_low);
}

long long arith_round_whole(double value)
{
    // Explicit cast reads the rounded value, whole already, as the integer it is
    return (long long)arith_round(value);
}

double arith_min(double one, double other)
{
    return (other < one) ? other : one;
}

double arith_max(double one, double other)
{
    return (other > one) ? other : one;
}

double arith_remainder(double value, double by)
{
    return value - (arith_floor(value / by) * by);
}

// the root: a guess from the bits halved, refined by four Newton steps
double arith_root(double value)
{
    if (value <= 0.0)
    {
        return 0.0;
    }
    // the root of an infinity is an infinity, and a NaN comes back as it is
    if (!arith_finite(value))
    {
        return value;
    }
    // a subnormal value scales up by 2^54 first, and its root scales back down by 2^27
    if (arith_exponent(value) == -ARITH_BIAS)
    {
        return arith_root(value * arith_value((embed_u64)(54LL + ARITH_BIAS) << ARITH_MANTISSA_BITS)) *
               arith_value((embed_u64)(-27LL + ARITH_BIAS) << ARITH_MANTISSA_BITS);
    }
    double root = arith_value((arith_bits(value) >> 1u) + 0x1FF7A3BEA91D9B1BULL);
    root = 0.5 * (root + (value / root));
    root = 0.5 * (root + (value / root));
    root = 0.5 * (root + (value / root));
    root = 0.5 * (root + (value / root));
    return root;
}

// pi over two in two parts, and two over pi. The two parts let the reduction lose little
#define ARITH_HALF_PI_HIGH 1.5707963267948966
#define ARITH_HALF_PI_LOW 6.123233995736766e-17
#define ARITH_TWO_OVER_PI 0.6366197723675814
// the angle past which the quadrant count would overflow: such an angle answers 0
#define ARITH_ANGLE_MAX 1.0e15

// the sine of `small`, which is within a quarter turn of 0, by its odd polynomial
EMBED_INLINE double arith_sin_small(double small)
{
    const double square = small * small;
    double sum = 1.0 / 6227020800.0;
    sum = (sum * square) - (1.0 / 39916800.0);
    sum = (sum * square) + (1.0 / 362880.0);
    sum = (sum * square) - (1.0 / 5040.0);
    sum = (sum * square) + (1.0 / 120.0);
    sum = (sum * square) - (1.0 / 6.0);
    return small + (small * square * sum);
}

// the cosine of `small`, which is within a quarter turn of 0, by its even polynomial
EMBED_INLINE double arith_cos_small(double small)
{
    const double square = small * small;
    double sum = -1.0 / 87178291200.0;
    sum = (sum * square) + (1.0 / 479001600.0);
    sum = (sum * square) - (1.0 / 3628800.0);
    sum = (sum * square) + (1.0 / 40320.0);
    sum = (sum * square) - (1.0 / 720.0);
    sum = (sum * square) + (1.0 / 24.0);
    sum = (sum * square) - 0.5;
    return 1.0 + (square * sum);
}

// The angle reduced to a quadrant, and the rest within an eighth of a turn of its axis
typedef struct
{
    double left;
    unsigned int quadrant;
} ArithQuadrant;

// `angle` as its quadrant count and the rest
EMBED_INLINE ArithQuadrant arith_quadrant(double angle)
{
    const double quarters = arith_round(angle * ARITH_TWO_OVER_PI);
    const double left = (angle - (quarters * ARITH_HALF_PI_HIGH)) - (quarters * ARITH_HALF_PI_LOW);
    // Explicit cast reads the quarters, whole and within the angle's bound, as the integer whose low bits name the
    // quadrant
    const long long count = (long long)quarters;
    // Explicit cast retains the two low bits of the count, the same for a negative count in two's complement
    return (ArithQuadrant){left, (unsigned int)((unsigned long long)count & 3ULL)};
}

double arith_sin(double angle)
{
    if (arith_abs(angle) > ARITH_ANGLE_MAX)
    {
        return 0.0;
    }
    const ArithQuadrant quadrant = arith_quadrant(angle);
    const double sine = arith_sin_small(quadrant.left);
    const double cosine = arith_cos_small(quadrant.left);
    const double by_quadrant[4] = {sine, cosine, -sine, -cosine};
    return by_quadrant[quadrant.quadrant];
}

double arith_cos(double angle)
{
    if (arith_abs(angle) > ARITH_ANGLE_MAX)
    {
        return 0.0;
    }
    const ArithQuadrant quadrant = arith_quadrant(angle);
    const double sine = arith_sin_small(quadrant.left);
    const double cosine = arith_cos_small(quadrant.left);
    const double by_quadrant[4] = {cosine, -sine, -cosine, sine};
    return by_quadrant[quadrant.quadrant];
}

// the natural logarithm of two in two parts, and of e in base two. The power past which e to it overflows, the power
// below which it is 0
#define ARITH_LN2_HIGH 0.6931471803691238
#define ARITH_LN2_LOW 1.9082149292705877e-10
#define ARITH_LOG2_E 1.4426950408889634
#define ARITH_EXP_MAX 709.0
#define ARITH_EXP_MIN -745.0

// two to the whole power `power`, which is between -1022 and 1023
EMBED_INLINE double arith_two_to(long long power)
{
    // Explicit cast reads the biased power, 1 through 2046 here, as the exponent field
    return arith_value((embed_u64)(power + ARITH_BIAS) << ARITH_MANTISSA_BITS);
}

// the power split into a whole count of ln 2 and the rest. Then e to the rest by its polynomial, with the count added
// to the exponent field
double arith_exp(double power)
{
    if (power > ARITH_EXP_MAX)
    {
        return ARITH_F64_MAX;
    }
    if (power < ARITH_EXP_MIN)
    {
        return 0.0;
    }
    const double count = arith_round(power * ARITH_LOG2_E);
    const double left = (power - (count * ARITH_LN2_HIGH)) - (count * ARITH_LN2_LOW);
    double sum = 1.0 / 479001600.0;
    sum = (sum * left) + (1.0 / 39916800.0);
    sum = (sum * left) + (1.0 / 3628800.0);
    sum = (sum * left) + (1.0 / 362880.0);
    sum = (sum * left) + (1.0 / 40320.0);
    sum = (sum * left) + (1.0 / 5040.0);
    sum = (sum * left) + (1.0 / 720.0);
    sum = (sum * left) + (1.0 / 120.0);
    sum = (sum * left) + (1.0 / 24.0);
    sum = (sum * left) + (1.0 / 6.0);
    sum = (sum * left) + 0.5;
    sum = (sum * left) + 1.0;
    sum = (sum * left) + 1.0;
    // Explicit cast reads the count, whole and between -1075 and 1023 here, as the integer power of two
    const long long whole = (long long)count;
    // the code applies a count below the reach of the exponent field in two halves, each within it
    const long long first = whole / 2LL;
    return (sum * arith_two_to(first)) * arith_two_to(whole - first);
}

// the square root of two, the bound that the mantissa folds about. The series of its logarithm then stays short
#define ARITH_ROOT_TWO 1.4142135623730951

// the exponent times ln 2, plus the logarithm of the mantissa by the series in (m - 1) / (m + 1). The mantissa folds
// into the range from the root of a half to the root of two
double arith_log(double value)
{
    if (value <= 0.0)
    {
        return -ARITH_F64_MAX;
    }
    // the exponent field of an infinity and of a NaN holds no power, and each comes back as it is
    if (!arith_finite(value))
    {
        return value;
    }
    double normal = value;
    embed_i64 below = 0;
    // a subnormal value scales up by 2^54 first, so that its exponent field holds its power
    if (arith_exponent(value) == -ARITH_BIAS)
    {
        normal = value * arith_value((embed_u64)(54LL + ARITH_BIAS) << ARITH_MANTISSA_BITS);
        below = 54;
    }
    embed_i64 exponent = arith_exponent(normal) - below;
    const embed_u64 mantissa_bits =
        (arith_bits(normal) & ((1ULL << ARITH_MANTISSA_BITS) - 1ULL)) | ((embed_u64)ARITH_BIAS << ARITH_MANTISSA_BITS);
    double mantissa = arith_value(mantissa_bits);
    if (mantissa > ARITH_ROOT_TWO)
    {
        mantissa *= 0.5;
        exponent += 1LL;
    }
    const double ratio = (mantissa - 1.0) / (mantissa + 1.0);
    const double square = ratio * ratio;
    double sum = 1.0 / 17.0;
    sum = (sum * square) + (1.0 / 15.0);
    sum = (sum * square) + (1.0 / 13.0);
    sum = (sum * square) + (1.0 / 11.0);
    sum = (sum * square) + (1.0 / 9.0);
    sum = (sum * square) + (1.0 / 7.0);
    sum = (sum * square) + (1.0 / 5.0);
    sum = (sum * square) + (1.0 / 3.0);
    sum = (sum * square) + 1.0;
    // Explicit cast widens the exponent to the double it scales
    return ((double)exponent * (ARITH_LN2_HIGH + ARITH_LN2_LOW)) + (2.0 * ratio * sum);
}

double arith_pow(double base, double power)
{
    if (base <= 0.0)
    {
        return 0.0;
    }
    return arith_exp(power * arith_log(base));
}

double arith_hypot(double across, double down)
{
    return arith_root((across * across) + (down * down));
}

// the tangent of an eighth of a turn, the bound that the argument of the arc tangent folds about
#define ARITH_TAN_EIGHTH 0.41421356237309503

// the arc tangent of `ratio`, between 0 and 1: folded about an eighth of a turn, then its odd series
EMBED_INLINE double arith_atan_unit(double ratio)
{
    const int folded = ratio > ARITH_TAN_EIGHTH;
    const double small = folded ? (ratio - 1.0) / (ratio + 1.0) : ratio;
    const double square = small * small;
    double sum = -1.0 / 27.0;
    sum = (sum * square) + (1.0 / 25.0);
    sum = (sum * square) - (1.0 / 23.0);
    sum = (sum * square) + (1.0 / 21.0);
    sum = (sum * square) - (1.0 / 19.0);
    sum = (sum * square) + (1.0 / 17.0);
    sum = (sum * square) - (1.0 / 15.0);
    sum = (sum * square) + (1.0 / 13.0);
    sum = (sum * square) - (1.0 / 11.0);
    sum = (sum * square) + (1.0 / 9.0);
    sum = (sum * square) - (1.0 / 7.0);
    sum = (sum * square) + (1.0 / 5.0);
    sum = (sum * square) - (1.0 / 3.0);
    sum = (sum * square) + 1.0;
    const double arc = small * sum;
    return folded ? (ARITH_PI / 4.0) + arc : arc;
}

double arith_atan(double ratio)
{
    const double size = arith_abs(ratio);
    const double arc = (size > 1.0) ? (ARITH_PI / 2.0) - arith_atan_unit(1.0 / size) : arith_atan_unit(size);
    return (ratio < 0.0) ? -arc : arc;
}

double arith_log1p(double value)
{
    // Near zero the ratio x / (2 + x) is the ratio of the logarithm's series for 1 + x, formed without the sum 1 + x.
    // Thus a small x keeps every bit. Away from zero, the logarithm of the sum is as exact
    if ((value < -0.25) || (value > 0.25))
    {
        return arith_log(1.0 + value);
    }
    const double ratio = value / (2.0 + value);
    const double square = ratio * ratio;
    double sum = 1.0 / 17.0;
    sum = (sum * square) + (1.0 / 15.0);
    sum = (sum * square) + (1.0 / 13.0);
    sum = (sum * square) + (1.0 / 11.0);
    sum = (sum * square) + (1.0 / 9.0);
    sum = (sum * square) + (1.0 / 7.0);
    sum = (sum * square) + (1.0 / 5.0);
    sum = (sum * square) + (1.0 / 3.0);
    sum = (sum * square) + 1.0;
    return 2.0 * ratio * sum;
}

double arith_expm1(double power)
{
    // Near zero the series x (1 + x/2 (1 + x/3 (...))) by Horner's rule, formed without the difference e^x - 1. Away
    // from zero, the difference is as exact
    if ((power < -0.5) || (power > 0.5))
    {
        return arith_exp(power) - 1.0;
    }
    double sum = 1.0;
    for (unsigned int term = 18u; term > 1u; term -= 1u)
    {
        sum = 1.0 + ((power / (double)term) * sum);
    }
    return power * sum;
}

double arith_atan2(double down, double across)
{
    // A point right of the vertical axis keeps the arc of its ratio. Left of it, the arc moves a half turn. It moves up
    // where the point is on or above the horizontal axis, and down where it is below. On the axis, the arc is a quarter
    // turn
    if (across > 0.0)
    {
        return arith_atan(down / across);
    }
    if (across < 0.0)
    {
        return arith_atan(down / across) + ((down >= 0.0) ? ARITH_PI : -ARITH_PI);
    }
    return (down > 0.0) ? (ARITH_PI / 2.0) : ((down < 0.0) ? -(ARITH_PI / 2.0) : 0.0);
}

double arith_acos(double cosine)
{
    const double bounded = arith_min(arith_max(cosine, -1.0), 1.0);
    if (bounded <= -1.0)
    {
        return ARITH_PI;
    }
    return 2.0 * arith_atan(arith_root((1.0 - bounded) / (1.0 + bounded)));
}

float arith_floor_f32(float value)
{
    // Explicit cast narrows the whole value, within the float's range, to the float
    return (float)arith_floor((double)value);
}

float arith_ceil_f32(float value)
{
    // Explicit cast narrows the whole value, within the float's range, to the float
    return (float)arith_ceil((double)value);
}

float arith_round_f32(float value)
{
    // Explicit cast narrows the whole value, within the float's range, to the float
    return (float)arith_round((double)value);
}

float arith_abs_f32(float value)
{
    // Explicit cast narrows a value that came from this float
    return (float)arith_abs((double)value);
}

float arith_min_f32(float one, float other)
{
    return (other < one) ? other : one;
}

float arith_max_f32(float one, float other)
{
    return (other > one) ? other : one;
}

float arith_root_f32(float value)
{
    // Explicit cast narrows the root, within the float's range, to the float
    return (float)arith_root((double)value);
}

float arith_sin_f32(float angle)
{
    // Explicit cast narrows a value between -1 and 1 to the float
    return (float)arith_sin((double)angle);
}

float arith_cos_f32(float angle)
{
    // Explicit cast narrows a value between -1 and 1 to the float
    return (float)arith_cos((double)angle);
}

float arith_pow_f32(float base, float power)
{
    // Explicit cast narrows the power to the float; a power past the float's range narrows to infinity
    return (float)arith_pow((double)base, (double)power);
}

float arith_hypot_f32(float across, float down)
{
    // Explicit cast narrows the length, within the float's range, to the float
    return (float)arith_hypot((double)across, (double)down);
}

float arith_acos_f32(float cosine)
{
    // Explicit cast narrows a value between 0 and pi to the float
    return (float)arith_acos((double)cosine);
}

long long arith_round_whole_f32(float value)
{
    return arith_round_whole((double)value);
}

double arith_log2(double value)
{
    if (value <= 0.0)
    {
        return -ARITH_F64_MAX;
    }
    int power = 0;
    // the mantissa between 0.5 and 1, then between 1 and 2, where the logarithm of 1 is 0
    const double mantissa = arith_frexp(value, &power) * 2.0;
    // Explicit cast takes the power of two, an int, as the whole part of the logarithm
    return (double)(power - 1) + (arith_log(mantissa) * ARITH_LOG2_E);
}

double arith_ldexp(double value, int power)
{
    // a step up of 2^1023 holds a normal factor, which scales a double exactly
    double scaled = value;
    int left = power;
    while (left > 1023)
    {
        scaled *= arith_value((embed_u64)(1023LL + ARITH_BIAS) << ARITH_MANTISSA_BITS);
        left -= 1023;
    }
    // a step down of 2^-969 is 2^-1022 times 2^53. A step rounds only below 2^-1022, where the whole result lies below
    // 2^-1075 and rounds to 0. Thus no result rounds twice
    while (left < -1022)
    {
        scaled *= arith_value((embed_u64)(-969LL + ARITH_BIAS) << ARITH_MANTISSA_BITS);
        left += 969;
    }
    // Explicit casts take the step, between -1022 and 1023, as the biased exponent of the factor
    return scaled * arith_value((embed_u64)((embed_i64)left + ARITH_BIAS) << ARITH_MANTISSA_BITS);
}

double arith_frexp(double value, int *power)
{
    *power = 0;
    if ((value == 0.0) || !arith_finite(value))
    {
        return value;
    }
    double normal = value;
    int below = 0;
    // a subnormal value scales up by 2^54 first, so that its exponent field holds its power
    if (arith_exponent(value) == -ARITH_BIAS)
    {
        normal = value * arith_value((embed_u64)(54LL + ARITH_BIAS) << ARITH_MANTISSA_BITS);
        below = 54;
    }
    // Explicit cast takes the unbiased exponent, which an int holds, one up for a mantissa below 1
    *power = (int)arith_exponent(normal) + 1 - below;
    const embed_u64 bits = arith_bits(normal);
    const embed_u64 retained = bits & (ARITH_SIGN | ((1ULL << ARITH_MANTISSA_BITS) - 1ULL));
    return arith_value(retained | ((embed_u64)(ARITH_BIAS - 1LL) << ARITH_MANTISSA_BITS));
}

int arith_is_nan(double value)
{
    return !arith_finite(value) && ((arith_bits(value) & ((1ULL << ARITH_MANTISSA_BITS) - 1ULL)) != 0ULL);
}

int arith_is_infinite(double value)
{
    return !arith_finite(value) && ((arith_bits(value) & ((1ULL << ARITH_MANTISSA_BITS) - 1ULL)) == 0ULL);
}

float arith_atan2_f32(float down, float across)
{
    // Explicit cast narrows the angle of the double entry to a float
    return (float)arith_atan2((double)down, (double)across);
}

float arith_exp_f32(float power)
{
    // Explicit cast narrows the value of the double entry to a float
    return (float)arith_exp((double)power);
}

float arith_remainder_f32(float value, float by)
{
    // Explicit cast narrows the remainder of the double entry to a float
    return (float)arith_remainder((double)value, (double)by);
}

long long arith_floor_whole(double value)
{
    // Explicit cast reads the floor, whole already, as the integer it is
    return (long long)arith_floor(value);
}

long long arith_ceil_whole(double value)
{
    // Explicit cast reads the ceiling, whole already, as the integer it is
    return (long long)arith_ceil(value);
}

// the largest root whose square a word of 64 bits holds
#define ARITH_ROOT_WHOLE_MAX 0xFFFFFFFFULL

// The root of the double nearest `square` is the first guess, limited to the largest root a word squares. Each step
// moves it by one until its square is at most `square` and the square of the next is past it
embed_u64 arith_root_whole(embed_u64 square)
{
    // Explicit casts widen the square to the nearest double, and read its root, at most 2^32, as the whole part of it
    embed_u64 root = (embed_u64)arith_root((double)square);
    if (root > ARITH_ROOT_WHOLE_MAX)
    {
        root = ARITH_ROOT_WHOLE_MAX;
    }
    while ((root * root) > square)
    {
        root -= 1ULL;
    }
    while ((root < ARITH_ROOT_WHOLE_MAX) && (((root + 1ULL) * (root + 1ULL)) <= square))
    {
        root += 1ULL;
    }
    return root;
}

double arith_clamp(double value, double least, double most)
{
    return arith_min(arith_max(value, least), most);
}

// The power of two that brings a subnormal value into the normal range, and the cube root of that power
#define ARITH_CBRT_UP 18014398509481984.0
#define ARITH_CBRT_DOWN 3.814697265625e-06

// The cube root: the sign aside, a subnormal value scaled up by 2^54, a guess from the bits over three, and five Newton
// steps. The root of the scale, 2^18, comes back off at the end
double arith_cbrt(double value)
{
    if ((value == 0.0) || !arith_finite(value))
    {
        return value;
    }
    double size = arith_abs(value);
    double after = 1.0;
    if (arith_exponent(size) == -ARITH_BIAS)
    {
        size *= ARITH_CBRT_UP;
        after = ARITH_CBRT_DOWN;
    }
    double root = arith_value((arith_bits(size) / 3ULL) + 0x2A9F7893782DA1CEULL);
    root = ((2.0 * root) + (size / (root * root))) / 3.0;
    root = ((2.0 * root) + (size / (root * root))) / 3.0;
    root = ((2.0 * root) + (size / (root * root))) / 3.0;
    root = ((2.0 * root) + (size / (root * root))) / 3.0;
    root = ((2.0 * root) + (size / (root * root))) / 3.0;
    return arith_copysign(root * after, value);
}

double arith_tan(double angle)
{
    if (arith_abs(angle) > ARITH_ANGLE_MAX)
    {
        return 0.0;
    }
    const ArithQuadrant quadrant = arith_quadrant(angle);
    const double sine = arith_sin_small(quadrant.left);
    const double cosine = arith_cos_small(quadrant.left);
    // an odd quadrant turns the tangent into minus its inverse
    return ((quadrant.quadrant & 1u) != 0u) ? -(cosine / sine) : (sine / cosine);
}

// the power of two past which the value is ARITH_F64_MAX, and the power below which it is 0
#define ARITH_EXP2_MAX 1024.0
#define ARITH_EXP2_MIN -1075.0

// The whole part of the power goes to arith_ldexp, which scales by it exactly. The fraction, 0 to 1, is e to the
// fraction times ln 2. A whole power has a fraction of 0, and its value is the power of two alone
double arith_exp2(double power)
{
    if (arith_is_nan(power))
    {
        return power;
    }
    if (power >= ARITH_EXP2_MAX)
    {
        return ARITH_F64_MAX;
    }
    if (power < ARITH_EXP2_MIN)
    {
        return 0.0;
    }
    const double whole = arith_floor(power);
    // the fraction is exact: the whole part holds no bit below the last bit of the power
    const double fraction = power - whole;
    const double scale = (fraction == 0.0) ? 1.0 : arith_exp(fraction * (ARITH_LN2_HIGH + ARITH_LN2_LOW));
    // Explicit cast reads the whole part, from -1075 to 1023 here, as the int power of two
    return arith_ldexp(scale, (int)whole);
}

// the logarithm of e in base ten
#define ARITH_LOG10_E 0.4342944819032518

double arith_log10(double value)
{
    if (value <= 0.0)
    {
        return -ARITH_F64_MAX;
    }
    return arith_log(value) * ARITH_LOG10_E;
}

double arith_asin(double sine)
{
    const double bounded = arith_clamp(sine, -1.0, 1.0);
    if (bounded >= 1.0)
    {
        return ARITH_PI / 2.0;
    }
    if (bounded <= -1.0)
    {
        return -(ARITH_PI / 2.0);
    }
    // the tangent of the arc is the sine over the cosine, and the cosine is the root of (1 - s)(1 + s)
    return arith_atan(bounded / arith_root((1.0 - bounded) * (1.0 + bounded)));
}

long long arith_floor_whole_f32(float value)
{
    return arith_floor_whole((double)value);
}

long long arith_ceil_whole_f32(float value)
{
    return arith_ceil_whole((double)value);
}

float arith_clamp_f32(float value, float least, float most)
{
    return arith_min_f32(arith_max_f32(value, least), most);
}

float arith_cbrt_f32(float value)
{
    // Explicit cast narrows the root, within the float's range, to the float
    return (float)arith_cbrt((double)value);
}

float arith_tan_f32(float angle)
{
    // Explicit cast narrows the tangent to the float; a tangent past the float's range narrows to infinity
    return (float)arith_tan((double)angle);
}

float arith_asin_f32(float sine)
{
    // Explicit cast narrows a value between minus and plus a quarter turn to the float
    return (float)arith_asin((double)sine);
}

float arith_atan_f32(float ratio)
{
    // Explicit cast narrows a value between minus and plus a quarter turn to the float
    return (float)arith_atan((double)ratio);
}

float arith_log_f32(float value)
{
    // Explicit cast narrows the logarithm to the float; -ARITH_F64_MAX narrows to minus infinity
    return (float)arith_log((double)value);
}

float arith_log2_f32(float value)
{
    // Explicit cast narrows the logarithm to the float; -ARITH_F64_MAX narrows to minus infinity
    return (float)arith_log2((double)value);
}
