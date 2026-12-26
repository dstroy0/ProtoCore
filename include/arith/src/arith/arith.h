// orior - ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
// arith.h: the arithmetic of the window and the printer on the bits of a double. A mask over the mantissa cuts the
// whole part, and the sign is a bit. The root is a guess from the bits, refined. The sine and the cosine are a quadrant
// and a short polynomial. The exponential and the logarithm are the exponent field and a short polynomial. Each float
// entry narrows its double
#ifndef ARITH_H
#define ARITH_H

#include "embed_compiler_directives.h"
#include "embed_types.h"

EMBED_BEGIN_DECLS

// the largest float, the largest double, and pi
#define ARITH_F32_MAX 3.402823466e+38F
#define ARITH_F64_MAX 1.7976931348623157e308
#define ARITH_PI 3.141592653589793

// the bits of `value`, and the value of `bits`
embed_u64 arith_bits(double value);
double arith_value(embed_u64 bits);

// the unbiased exponent of `value`, and whether `value` is a number with a finite value
embed_i64 arith_exponent(double value);
int arith_finite(double value);

// `value` with its sign bit clear
double arith_abs(double value);

// 1 where `value` has its sign bit, a negative zero and a negative NaN among them, else 0
int arith_sign_bit(double value);

// `magnitude` with the sign bit of `sign`, as copysign gives it
double arith_copysign(double magnitude, double sign);

// the positive infinity, and the quiet NaN of a clear sign bit
double arith_infinity(void);
double arith_nan(void);

// `value` with its fraction bits cleared, toward zero: `value` itself where it is whole, infinite or not a number
double arith_whole(double value);

// the largest whole value at or below `value`, and the smallest at or above it
double arith_floor(double value);
double arith_ceil(double value);

// the whole value nearest `value`, with a half away from zero, and the same as an integer
double arith_round(double value);
long long arith_round_whole(double value);

// the whole value nearest `value`, with a half to the even one of the two
double arith_round_even(double value);

// the largest whole value at or below `value`, and the smallest at or above it, each as an integer
long long arith_floor_whole(double value);
long long arith_ceil_whole(double value);

// the largest whole number whose square is at most `square`, exact for each value of 64 bits
embed_u64 arith_root_whole(embed_u64 square);

// The error of the product of `one` and `other`: the exact product less the double nearest it. The value is exact
// where each factor is below 2^996 in magnitude and the error is a normal double
double arith_product_error(double one, double other);

// the smaller of two values, and the larger
double arith_min(double one, double other);
double arith_max(double one, double other);

// `value` kept between `least` and `most`, as arith_min of arith_max gives it: a NaN `value` comes back as it is
double arith_clamp(double value, double least, double most);

// what remains of `value` after the whole multiples of `by` below it: between 0 and `by` for a positive `by`
double arith_remainder(double value, double by);

// the square root of `value`: 0 for a value at or below 0, and an infinity or a NaN as it is
double arith_root(double value);

// the cube root of `value`, with the sign of `value`: an infinite value, a zero or a NaN comes back as it is
double arith_cbrt(double value);

// the sine and the cosine of `angle` in radians: 0 for an angle past 1.0e15 either way
double arith_sin(double angle);
double arith_cos(double angle);

// the tangent of `angle` in radians: 0 for an angle past 1.0e15 either way
double arith_tan(double angle);

// e to the power `power`: ARITH_F64_MAX past 709, 0 below -745
double arith_exp(double power);

// Two to the power `power`. A whole power from -1074 to 1023 gives the power of two exactly. The value is ARITH_F64_MAX
// at 1024 and past it, 0 below -1075, and a NaN comes back as it is
double arith_exp2(double power);

// the natural logarithm of `value`: -ARITH_F64_MAX for a value at or below 0, and an infinity or a NaN as it is
double arith_log(double value);

// the logarithm of base ten of `value`: -ARITH_F64_MAX for a value at or below 0
double arith_log10(double value);

// `base` to the power `power`, for a base at or above 0: 0 for a base of 0
double arith_pow(double base, double power);

// the length of the line from the origin to the point `across`, `down`
double arith_hypot(double across, double down);

// the arc tangent of `ratio`, in radians between minus and plus a quarter turn
double arith_atan(double ratio);

// the natural logarithm of 1 + `value`, exact to its last bits where `value` is near zero
double arith_log1p(double value);

// e to `power`, less one, exact to its last bits where `power` is near zero
double arith_expm1(double power);

// the angle of the point `across`, `down` from the horizontal axis, in radians between minus and plus a half turn
double arith_atan2(double down, double across);

// the arc cosine of `cosine`, in radians from 0 to pi, a value past 1 or -1 read as that bound
double arith_acos(double cosine);

// the arc sine of `sine`, in radians between minus and plus a quarter turn, a value past 1 or -1 read as that bound
double arith_asin(double sine);

// The logarithm of base two of `value`: the exponent field plus that of the mantissa. It is exact for a power of two,
// and -ARITH_F64_MAX for a value at or below 0
double arith_log2(double value);

// `value` times 2 to the power `power`, by steps that each scale by a power of two exactly, as ldexp scales it
double arith_ldexp(double value, int power);

// The mantissa of `value` between 0.5 and 1, with its sign, and the power of two in `*power`, as frexp splits it. A
// value of 0, an infinite value or not a number comes back as it is, with 0 in `*power`
double arith_frexp(double value, int *power);

// 1 where `value` is not a number, else 0, and 1 where it is infinite, else 0
int arith_is_nan(double value);
int arith_is_infinite(double value);

// the float entries, each its double narrowed
float arith_floor_f32(float value);
float arith_ceil_f32(float value);
float arith_round_f32(float value);
float arith_abs_f32(float value);
float arith_min_f32(float one, float other);
float arith_max_f32(float one, float other);
float arith_root_f32(float value);
float arith_sin_f32(float angle);
float arith_cos_f32(float angle);
float arith_pow_f32(float base, float power);
float arith_hypot_f32(float across, float down);
float arith_acos_f32(float cosine);
float arith_atan2_f32(float down, float across);
float arith_exp_f32(float power);
float arith_remainder_f32(float value, float by);
long long arith_round_whole_f32(float value);
long long arith_floor_whole_f32(float value);
long long arith_ceil_whole_f32(float value);
float arith_clamp_f32(float value, float least, float most);
float arith_cbrt_f32(float value);
float arith_tan_f32(float angle);
float arith_asin_f32(float sine);
float arith_atan_f32(float ratio);
float arith_log_f32(float value);
float arith_log2_f32(float value);

EMBED_END_DECLS

#endif
