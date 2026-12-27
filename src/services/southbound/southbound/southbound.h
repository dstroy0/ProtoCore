// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file southbound.h
 * @brief Southbound protocol-driver framework (PROTOCORE_ENABLE_SOUTHBOUND).
 *
 * The northbound surface of this library is HTTP/WS/SNMP/etc. to a controller. The *southbound* surface
 * is the field devices it polls and drives (a Modbus slave, a BACnet controller, a raw sensor over
 * SPI/I2C/UART). Today Modbus master is the one such driver, hand-wired by the app. This is the uniform
 * seam every southbound driver plugs into. Thus the app addresses any field device the same way regardless
 * of the wire protocol underneath: register a driver (a small vtable + its instance context), then
 * read/write *points* (registers, coils, objects) by driver name through one facade.
 *
 * One owner, one API: the framework owns driver lookup + dispatch. Each driver owns its own transport
 * (it is handed the point id and returns the value, doing whatever Modbus/BACnet/GPIO I/O it needs). The
 * block (matrix) read/write is the atomic multi-point path - a contiguous span of points moved in one
 * driver call, which a protocol like Modbus can satisfy as a single request.
 *
 * Pure registry + dispatch: no heap, no stdlib, host-testable with a fake driver. Drivers are borrowed
 * (the caller keeps the SouthboundDriver + its ctx alive for the registry's lifetime).
 *
 * A caller sets the members a call takes, invokes it through ::Southbound, and reads the outcome off the
 * same handle. The module exports one symbol, @ref Southbound; everything in southbound.c has internal
 * linkage.
 */

#ifndef PROTOCORE_SOUTHBOUND_H
#define PROTOCORE_SOUTHBOUND_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SOUTHBOUND

EMBED_BEGIN_DECLS

// Southbound result codes. A dispatch reports SB_OK / a count, or a negative code, through
// SouthboundNs::i32. Thus a caller's `< 0` and `== SB_OK` checks stay cast-free. A driver may also
// return its own negative transport error, which is passed through unchanged.
#define SB_OK 0               ///< success.
#define SB_ERR_NOT_FOUND -1   ///< no registered driver by that name.
#define SB_ERR_UNSUPPORTED -2 ///< the driver does not implement that operation.
#define SB_ERR_ARG -3         ///< a null / out-of-range argument.
#define SB_ERR_FULL -4        ///< the registry is full (registration only).
#define SB_ERR_DUP -5         ///< a driver with that name is already registered.

/**
 * @brief One southbound driver: a vtable over an application-owned transport context.
 *
 * @p read / @p write move a single point; @p read_block / @p write_block move a contiguous span of
 * points atomically (may be null - the framework then reports SB_ERR_UNSUPPORTED). Every callback takes
 * the driver's own @p ctx first. A callback returns SB_OK / a count on success, or a negative code on
 * failure (its own transport error, propagated unchanged).
 */
typedef struct
{
    const char *name;                                                            ///< unique driver name (borrowed).
    int (*read)(void *ctx, embed_u32 point, embed_i32 *value_out);               ///< read one point.
    int (*write)(void *ctx, embed_u32 point, embed_i32 value);                   ///< write one point.
    int (*read_block)(void *ctx, embed_u32 first, embed_i32 *out, embed_word n); ///< read n points -> out (>=0 count).
    int (*write_block)(void *ctx, embed_u32 first, const embed_i32 *in, embed_word n); ///< write n points (>=0 count).
    void *ctx; ///< driver instance state (borrowed).
} SouthboundDriver;

/** @brief The one point a read or a write moves. */
typedef struct
{
    embed_u32 point;      ///< the point id (register, coil, object) the call addresses
    embed_i32 value;      ///< the value a write carries
    embed_i32 *value_out; ///< where a read lands the value it got
} SouthboundPointArgs;

/** @brief The contiguous span of points a block read or a block write moves in one driver call. */
typedef struct
{
    embed_u32 first;     ///< the first point id of the span
    embed_i32 *out;      ///< where a block read lands the values it got
    const embed_i32 *in; ///< the values a block write carries
    embed_word n;        ///< how many points the span covers
} SouthboundBlockArgs;

/**
 * @brief The southbound facade: register drivers, then move points by driver name.
 *
 * @c add takes the keyword-free name of the registration call; every other member carries the name of
 * the operation it performs.
 *
 * @var SouthboundVars::name
 *                               the driver a lookup or a dispatch addresses
 * @var SouthboundVars::drv
 *                               the driver an add registers (borrowed; must outlive the registry)
 * @var SouthboundVars::point
 *                               the one point a read or a write moves
 * @var SouthboundVars::block
 *                               the span of points a block read or a block write moves
 * @var SouthboundVars::i32
 *                               SB_OK / a count from a registration or a dispatch, or a negative code
 * @var SouthboundVars::n
 *                               how many drivers the registry holds
 * @var SouthboundVars::driver
 *                               the driver a find matched, or null
 * @var SouthboundNs::add
 *                                register @c drv: SB_OK, SB_ERR_ARG, SB_ERR_DUP or SB_ERR_FULL
 * @var SouthboundNs::clear
 *                                drop all registrations
 * @var SouthboundNs::count
 *                                how many drivers are registered
 * @var SouthboundNs::find
 *                                look up @c name
 * @var SouthboundNs::read
 *                                read @c point.point from @c name
 * @var SouthboundNs::write
 *                                write @c point.value to @c point.point of @c name
 * @var SouthboundNs::read_block
 *                                read @c block.n points from @c name, starting at @c block.first
 * @var SouthboundNs::write_block
 *                                write @c block.n points to @c name, starting at @c block.first
 */
typedef struct
{
    const char *name;            ///< the driver a lookup or a dispatch addresses
    const SouthboundDriver *drv; ///< the driver an add registers
    SouthboundPointArgs point;   ///< the one point a read or a write moves
    SouthboundBlockArgs block;   ///< the span a block read or a block write moves
    embed_i32 i32;
    embed_word n;
    const SouthboundDriver *driver;
} SouthboundVars;

/** @brief The operands and the outcome. */
extern SouthboundVars SouthboundV;

/** @brief The entries. */
typedef struct
{
    void (*const add)(embed_u8 *work);
    void (*const clear)(embed_u8 *work);
    void (*const count)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
    void (*const read)(embed_u8 *work);
    void (*const write)(embed_u8 *work);
    void (*const read_block)(embed_u8 *work);
    void (*const write_block)(embed_u8 *work);
} SouthboundNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SouthboundV, or a region of the borrow at a fixed offset.
void protocore_southbound_add(embed_u8 *work);
void protocore_southbound_clear(embed_u8 *work);
void protocore_southbound_count(embed_u8 *work);
void protocore_southbound_find(embed_u8 *work);
void protocore_southbound_read(embed_u8 *work);
void protocore_southbound_write(embed_u8 *work);
void protocore_southbound_read_block(embed_u8 *work);
void protocore_southbound_write_block(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Southbound.add(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const SouthboundNs Southbound __attribute__((unused)) = {
    .add = protocore_southbound_add,
    .clear = protocore_southbound_clear,
    .count = protocore_southbound_count,
    .find = protocore_southbound_find,
    .read = protocore_southbound_read,
    .write = protocore_southbound_write,
    .read_block = protocore_southbound_read_block,
    .write_block = protocore_southbound_write_block,
};

/**
 * @brief The PROTOCORE_SOUTHBOUND_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_southbound_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SOUTHBOUND

#endif // PROTOCORE_SOUTHBOUND_H
