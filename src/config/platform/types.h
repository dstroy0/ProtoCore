// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file types.h
 * @brief The primitive types every other file is written in. They are those of embedded_types.
 *
 * embed_types.h states each width, embed_bool, ::embed_word and ::embed_index. The build states
 * EMBED_WORD_BITS and EMBED_INDEX_BITS for each target, so that ProtoCore, MMgr and idemIP read one word and
 * one index.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_TYPES_H
#define PROTOCORE_TYPES_H

#include "embed_atomic.h"              // the atomic words, for each field that two tasks reach
#include "embed_compiler_directives.h" // EMBED_INLINE, EMBED_BEGIN_DECLS, EMBED_ENUM_BYTE
#include "embed_dispatch_layout.h"     // EMBED_CALL, which the C++ arm below restates
#include "embed_types.h"               // the widths, embed_bool, embed_word and embed_index

// C++ has no compound literal to take the address of. Thus a C++ translation unit builds the
// argument struct as a temporary. It lives to the end of the full expression, which is the call.
#ifdef __cplusplus
extern "C++"
{
    template <typename ArgsType> const ArgsType *protocore_call_args(const ArgsType &args)
    {
        return &args;
    }
}
#undef EMBED_CALL
#define EMBED_CALL(entry_, ArgsType_, ...) entry_(protocore_call_args(ArgsType_{__VA_ARGS__}))
#endif

/** @brief The largest value of an ::embed_word. It stands for no bound, and for a length that no buffer has. */
#define PROTOCORE_WORD_MAX ((embed_word) ~(embed_word)0u)

/** @brief The largest finite value of a float. */
#define PROTOCORE_FLOAT_MAX 3.40282346638528859811704183484516925e+38

#endif // PROTOCORE_TYPES_H
