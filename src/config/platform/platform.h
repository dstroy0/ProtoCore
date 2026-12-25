// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file platform.h
 * @brief The platform contract: what the library asks of a target, in the library's own words.
 *
 * Nothing here names a vendor. The file src/ports/port_detect.h resolves the axis itself, and then pulls in exactly one
 * `ports/<port>/` header. This file states the questions that header has to answer and refuses the build, by name,
 * for any it did not.
 *
 * Two kinds of thing live here:
 *   - the capability questions (PROTOCORE_HAS_*): does this part carry the thing at all. Each is
 *     `#ifndef`. Thus a build states what it has with a define, and an unanswered one is an `#error`
 *     and not a silent 0.
 *   - the seams (protocore_platform_*): declared under the capability that answers whether the part
 *     carries the thing. Thus a call to an absent one is a compile error, not a link-time surprise.
 *
 * It is also the assembly point. It brings in the vendor axis, the board profile, the widths, the types built from
 * them, the capability floors and questions, and the seams. They come in the one order where each depends on the last.
 * Nothing here includes a standard header; only config/platform/types.h does.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PLATFORM_H
#define PROTOCORE_PLATFORM_H

// EMBED_INLINE, settled before the parse of any body. The vendor header below defines its seams with it. Thus the
// linkage comes first.
#include "config/platform/compiler_directives.h"
// The vendor axis, then the one vendor header that answers the capability questions below.
#include "ports/port_detect.h"
// What a namespace is: PROTOCORE_NS, PROTOCORE_NS_LAYOUT, PROTOCORE_CALL. They are beside the linkage, for the same
// reason: every module writes its dispatch table with these. Thus they come before the parse of any table.
#include "config/platform/ns_contract.h"
// Per-variant default sizing (chip / PSRAM / flash profiles). It comes before the widths. Thus a board profile can
// state PROTOCORE_HW_WORD_BITS. A -D override still wins (every default is #ifndef).
#include "ports/board_profiles/board_profile.h"

// ---------------------------------------------------------------------------
// Platform widths
// ---------------------------------------------------------------------------
// The three numbers that every primitive type and every lane mask comes from (embed_types.h,
// verbum_scrutor.h). They are `#define`s and not typedefs. Thus they take part in preprocessor
// arithmetic, `#if` can test them, and build_opt.h or -D can override them like every other knob.
// A check below tests each one. Thus a bad value stops the build here, with its name, and not at
// the first expression that assumed it.

/**
 * @brief The target's natural register width, in bits.
 *
 * The width that a value has while the code works on it. Arithmetic narrower than the register is not cheaper on any
 * part in the target list. It costs the mask or sign-extend that keeps the unused half correct. Thus the library states
 * the register once, and narrows only at a boundary.
 */
// The die states its register width in src/ports/board_profiles/ (PROTOCORE_HW_WORD_BITS, floored at 32 for every part
// in the target list); this only names it. The value does NOT come from the toolchain, because the host toolchain is
// 64-bit. An inference would give the host build 8-byte lane math, an 8-byte move ladder and 64-bit index arithmetic.
// No target executes that shape, and the machine that measures it does not ship. A -D override still wins, for a 64-bit
// port or a width experiment.
#ifndef EMBED_WORD_BITS
#define EMBED_WORD_BITS PROTOCORE_HW_WORD_BITS
#endif

/**
 * @brief Bits in every offset, length and capacity the library declares (protocore_idx).
 *
 * Replaces `size_t`, whose width comes from the target's pointer. Thus that width differs between a device build and
 * the host test that proves it. The same source would then emit different index arithmetic in the two places where it
 * must agree. 32 addresses far more than any pool here; a target whose every buffer is under 64 KB may set 16.
 */
#ifndef EMBED_INDEX_BITS
#define EMBED_INDEX_BITS 32
#endif

/**
 * @brief Bits in the lane carrier the byte-parallel scans and compares work in.
 *
 * Defaults to the register width, which gives the lane algebra its value: one word test answers for PROTO_SWAR_BITS/8
 * bytes at once. Set it lower only to model a narrower machine. The compiler builds a carrier WIDER than the register
 * from halves, and it is measurably slower than the width it decomposes into. 8 is legal and degenerates to one lane
 * per word. That is the honest setting for a part with no wider register.
 */
#ifndef PROTO_SWAR_BITS
#define PROTO_SWAR_BITS EMBED_WORD_BITS
#endif

// The code above settles the widths. Thus the types built from them come next. The file types.h is the only file in the
// library that includes a standard header.
#include "config/platform/types.h"

// What seams exist to call at all, then the capability questions the vendor had to answer.
#include "config/hardware_capabilities/hw_caps_en.h"
#include "config/hardware_capabilities/hw_caps_en_error.h"

// The library's own constants, and the seams each capability promises.
#include "config/hardware_capabilities/hw_caps_prototypes.h"
#include "config/platform/platform_defines.h"
#include "config/platform/platform_prototypes.h"

// Every width and ordering rule the above had to satisfy.
// The accelerator HALs the selected arm answers with, in the types settled above.
#include "ports/port_hal.h"

#include "config/platform/platform_error.h"

#endif // PROTOCORE_PLATFORM_H
