// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file atc.h
 * @brief ATC (Advanced Traffic Controller) field-I/O interop snapshot (PROTOCORE_ENABLE_ATC).
 *
 * The ATC standard moves traffic cabinets to a standard Linux engine with an ITS-Cabinet / ATC field-I/O
 * API (the FIO): the controller reads detector/input points and drives signal/output points through a
 * fixed I/O map. ATC is a host-platform spec more than a wire protocol. Thus the useful slice for this
 * library is *interop*: exposing this device's field-I/O (which it already gathers via the shipped NTCIP
 * / NEMA-TS2 / gpio services) to an ATC engine over the existing HTTP surface, as a compact JSON snapshot.
 *
 * This is that snapshot codec: a fixed table of named field-I/O points (each an input or output bit or
 * byte) that `protocore_atc_snapshot_json` serializes as `{"inputs":[...],"outputs":[...]}` for a GET, and a
 * setter to drive an output point from an ATC command. Pure, zero heap, no stdlib, host-testable.
 */

#ifndef PROTOCORE_ATC_H
#define PROTOCORE_ATC_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_ATC

EMBED_BEGIN_DECLS

/** @brief One ATC field-I/O point. */
typedef struct
{
    const char *name;     ///< the FIO point name (borrowed), e.g. "det.1", "phase.2.green".
    embed_bool is_output; ///< true = an output (a driver the controller sets), false = an input (a sensor).
    embed_u8 value;       ///< the current 8-bit value (a bit is 0/1; a byte is 0..255).
} AtcPoint;

/** @brief The field-I/O map: a fixed table of points the ATC engine sees. */
typedef struct
{
    AtcPoint *points;
    embed_word count;
} AtcFieldIo;

/**
 * @brief Serialize the field-I/O map as `{"inputs":[{"name":..,"value":..},...],"outputs":[...]}`.
 * @return length written (excl NUL), or 0 on overflow / bad args. Point names are JSON-escaped.
 */
embed_word protocore_atc_snapshot_json(const AtcFieldIo *io, char *out, embed_word cap);

/**
 * @brief Drive an output point by name from an ATC command.
 * @return true if the named point exists and is an output (its value is set); false otherwise.
 */
embed_bool protocore_atc_set_output(AtcFieldIo *io, const char *name, embed_u8 value);

/** @brief Read a point's value by name; @p found (may be null) reports whether it existed. */
embed_u8 protocore_atc_get(const AtcFieldIo *io, const char *name, embed_bool *found);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ATC

#endif // PROTOCORE_ATC_H
