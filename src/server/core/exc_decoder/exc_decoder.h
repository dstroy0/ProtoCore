// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file exc_decoder.h
 * @brief Panic / exception decoder for a live diagnostics panel (PROTOCORE_ENABLE_EXC_DECODER).
 *
 * When the part panics it prints a dump: a cause ("LoadProhibited"), a per-core register
 * dump (PC, EXCVADDR, ...), and a backtrace of `PC:SP` frame pairs. To resolve those PCs to file:line an
 * addr2line-style panel needs the firmware ELF, which lives off-device - so the on-device job is to
 * *extract and present* the raw decode: the cause, the faulting PC + data address, and the ordered
 * backtrace PC list, served as JSON for a live "/exception" panel (the browser or a build server then
 * resolves symbols). This is that extractor.
 *
 * It parses the panic text an app captures (from the console, a saved crash line, or a text rendering of
 * the core-dump partition) into a structured ExcInfo, and serializes it. Pure, zero heap, no stdlib
 * (hand-rolled hex/decimal parsing), host-testable against a captured panic string.
 */

#ifndef PROTOCORE_EXC_DECODER_H
#define PROTOCORE_EXC_DECODER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_EXC_DECODER

EMBED_BEGIN_DECLS

#include "server/storage/mnt/mnt.h" // protocore_mnt_backend - the store a dump is offloaded to
#ifndef PROTOCORE_EXC_MAX_FRAMES
#define PROTOCORE_EXC_MAX_FRAMES 32 ///< backtrace frames retained (a panic rarely exceeds this).
#endif

/** @brief One backtrace frame: a program counter and its stack pointer. */
typedef struct
{
    embed_u32 pc;
    embed_u32 sp;
} ExcFrame;

/** @brief A decoded panic. Fields not found in the input are left at their zeroed / -1 defaults. */
typedef struct
{
    int core;                                  ///< panicking core number, or -1 if not present.
    char cause[32];                            ///< exception cause text (e.g. "LoadProhibited"), "" if absent.
    embed_u32 pc;                              ///< faulting PC (register-dump PC, else first backtrace frame).
    embed_u32 excvaddr;                        ///< faulting data address (EXCVADDR), 0 if absent.
    embed_bool has_excvaddr;                   ///< true if an EXCVADDR field was present.
    ExcFrame frames[PROTOCORE_EXC_MAX_FRAMES]; ///< backtrace, outermost-first as printed.
    embed_word frame_count;
} ExcInfo;

/** @brief The panic a call reads, and where the decoded form lands. */
typedef struct
{
    const char *text; ///< the printed panic dump a parse walks
    ExcInfo *info;    ///< where a parse or a summary lands the decoded panic
} ExcParseArgs;

/** @brief Where a stored crash image sits, and how much of it there is. */
typedef struct
{
    embed_u32 addr;  ///< absolute flash address of the image
    embed_word size; ///< image size in bytes
} ExcCoreDump;

/** @brief The stored crash image: the span a call names, and where its bytes land. */
typedef struct
{
    ExcCoreDump *img;                      ///< where a presence check reports the image it found
    embed_word offset;                     ///< where in the image a read starts
    void *buf;                             ///< where those bytes land
    embed_word len;                        ///< how many
    const protocore_mnt_backend *file_sys; ///< the filesystem a save writes through
    const char *path;                      ///< the file it writes
} ExcDumpArgs;

/** @brief Where a report is written. */
typedef struct
{
    char *out;      ///< where the JSON lands
    embed_word cap; ///< how much room it has
} ExcOutArgs;

/**
 * @brief The panic decoder and the stored crash image.
 *
 * A caller sets the members a call takes, invokes it through ::Exc, and reads the outcome off the
 * same handle. The decoding is pure; the image calls reach the platform seam.
 *
 * @var ExcVars::parse_args
 *                                the panic a call reads, and where the decoded form lands
 * @var ExcVars::dump
 *                                the stored crash image: the span a call names, and where it lands
 * @var ExcVars::out_args
 *                                where a report is written
 * @var ExcVars::ok
 *                                a call's true/false outcome
 * @var ExcVars::n
 *                                bytes a report wrote, or 0 when it did not fit
 * @var ExcDecoderNs::parse
 *                                decode a printed panic dump
 * @var ExcDecoderNs::json
 *                                serialize a decoded panic
 * @var ExcDecoderNs::present
 *                                a stored crash image exists and verifies
 * @var ExcDecoderNs::summary
 *                                the stored image's summary, decoded into an ExcInfo
 * @var ExcDecoderNs::read
 *                                read a span of the stored image
 * @var ExcDecoderNs::save
 *                                stream the whole image to a file
 * @var ExcDecoderNs::erase
 *                                discard the stored image
 *
 * No storage member: the parse works in the caller's ExcInfo and the image lives in the part.
 */
typedef struct
{
    ExcParseArgs parse_args;
    ExcDumpArgs dump;
    ExcOutArgs out_args;
    embed_bool ok;
    embed_word n;
} ExcVars;

/** @brief The operands and the outcome. */
extern ExcVars ExcV;

/** @brief The entries. */
typedef struct
{
    void (*const parse)(const embed_u8 *work);
    void (*const json)(const embed_u8 *work);
    void (*const present)(const embed_u8 *work);
    void (*const summary)(const embed_u8 *work);
    void (*const read)(const embed_u8 *work);
    void (*const save)(const embed_u8 *work);
    void (*const erase)(const embed_u8 *work);
} ExcDecoderNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ExcV, or a region of the borrow at a fixed offset.
void protocore_exc_parse(const embed_u8 *work);
void protocore_exc_json(const embed_u8 *work);
#if PROTOCORE_HAS_VENDOR_COREDUMP
void protocore_exc_present(const embed_u8 *work);
void protocore_exc_summary(const embed_u8 *work);
void protocore_exc_read(const embed_u8 *work);
void protocore_exc_save(const embed_u8 *work);
void protocore_exc_erase(const embed_u8 *work);
#endif

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Exc.parse(work)` resolves to a named function and
// becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const ExcDecoderNs Exc __attribute__((unused)) = {
    .parse = protocore_exc_parse,
    .json = protocore_exc_json,
#if PROTOCORE_HAS_VENDOR_COREDUMP
    .present = protocore_exc_present,
    .summary = protocore_exc_summary,
    .read = protocore_exc_read,
    .save = protocore_exc_save,
    .erase = protocore_exc_erase,
#else
    .present = EMBED_NULL,
    .summary = EMBED_NULL,
    .read = EMBED_NULL,
    .save = EMBED_NULL,
    .erase = EMBED_NULL,
#endif
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EXC_DECODER

#endif // PROTOCORE_EXC_DECODER_H
