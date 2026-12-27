// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sunspec.h
 * @brief SunSpec Modbus device-information-model codec (PROTOCORE_ENABLE_SUNSPEC) - zero-heap
 *        model-chain walker + register-point readers and a map builder, layered on the
 *        holding-register model so a solar inverter / meter / battery is interoperable.
 *
 * A SunSpec map (SunSpec Device Information Model) lives in a contiguous holding-register
 * block and is laid out as raw big-endian 16-bit registers:
 * @code
 *   "SunS" (0x53756E53, 2 registers)        // well-known identifier
 *   [Model ID][Length L][L body registers]  // repeated, one per model
 *   ...
 *   [0xFFFF][0]                             // end model terminates the map
 * @endcode
 * Length L is the number of registers after the length point (the model body). Models are
 * contiguous (no gap between them). Common model = ID 1.
 *
 * The reader is a cursor over the received register bytes (big-endian, 2 bytes/register):
 * verify the marker, then walk each model and read typed points by register offset. The
 * writer emits the same layout (marker, model headers + points, end model) for a device
 * exposing its own map. Marker / header format verified against the SunSpec spec.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SUNSPEC_H
#define PROTOCORE_SUNSPEC_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SUNSPEC

EMBED_BEGIN_DECLS

#define SUNSPEC_MARKER 0x53756E53u ///< "SunS"
#define SUNSPEC_END_MODEL 0xFFFFu  ///< end-model id
#define SUNSPEC_COMMON_MODEL 1     ///< common model id

/** @brief One model located in the register map. @ref body points INTO the source buffer. */
typedef struct
{
    embed_u16 id;
    embed_u16 length;     ///< body registers (after the length point)
    const embed_u8 *body; ///< model body, big-endian (id+length header excluded)
    embed_word body_len;  ///< length * 2 bytes
} SunSpecModel;

// ---- reader ----

/** @brief True if the SunS identifier (0x53756E53) is at the head of @p regs. */
embed_bool protocore_sunspec_check_marker(const embed_u8 *regs, embed_word len);

/** @brief Begin a walk: verifies the marker and sets *offset just past it (to 4). */
embed_bool protocore_sunspec_begin(const embed_u8 *regs, embed_word len, embed_word *offset);

/**
 * @brief Read the model at *offset and advance past it.
 * @return true and fills @p out for a model; false at the end model (0xFFFF) or on truncation.
 */
embed_bool protocore_sunspec_next_model(const embed_u8 *regs, embed_word len, embed_word *offset, SunSpecModel *out);

// Typed point readers at a register offset within a model body (big-endian).
embed_u16 protocore_sunspec_u16(const embed_u8 *body, embed_word reg);
embed_i16 protocore_sunspec_i16(const embed_u8 *body, embed_word reg);
embed_u32 protocore_sunspec_u32(const embed_u8 *body, embed_word reg);
embed_i32 protocore_sunspec_i32(const embed_u8 *body, embed_word reg);

/**
 * @brief Copy a SunSpec string point (@p nregs registers, NUL-padded) into @p out.
 * @return true on success (NUL-terminated, content up to the first NUL), false on bad args.
 */
embed_bool protocore_sunspec_string(const embed_u8 *body, embed_word reg, embed_word nregs, char *out,
                                    embed_word out_cap);

// ---- writer ----

/** @brief Cursor for building a SunSpec map. Treat the fields as opaque. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    embed_word pos;
    embed_bool error;
} SunSpecWriter;

void protocore_sunspec_writer_init(SunSpecWriter *w, embed_u8 *buf, embed_word cap);
embed_bool protocore_sunspec_write_marker(SunSpecWriter *w); ///< "SunS"
embed_bool protocore_sunspec_write_model_header(SunSpecWriter *w, embed_u16 id, embed_u16 length);
embed_bool protocore_sunspec_write_u16(SunSpecWriter *w, embed_u16 v);
embed_bool protocore_sunspec_write_i16(SunSpecWriter *w, embed_i16 v);
embed_bool protocore_sunspec_write_u32(SunSpecWriter *w, embed_u32 v);
embed_bool protocore_sunspec_write_i32(SunSpecWriter *w, embed_i32 v);
embed_bool protocore_sunspec_write_string(SunSpecWriter *w, const char *s,
                                          embed_word nregs);        ///< nregs registers, NUL-padded
embed_bool protocore_sunspec_write_end_model(SunSpecWriter *w);     ///< [0xFFFF][0]
embed_word protocore_sunspec_writer_finish(const SunSpecWriter *w); ///< bytes written, or 0 on overflow

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SUNSPEC

#endif // PROTOCORE_SUNSPEC_H
