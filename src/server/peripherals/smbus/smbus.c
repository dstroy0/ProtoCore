// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file smbus.c
 * @brief SMBus 3.1 transaction shapes - implementation. See smbus.h.
 *
 * The PEC of a read covers two spans that are apart in the frame. These are the command that goes out and the
 * data that comes back, with an address byte in front of each. The begin / update / final form of the CRC
 * engine walks them in place. Thus the PEC needs no copy of either span.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_SMBUS

#if !PROTOCORE_HAS_BUS
#error "ProtoCore: PROTOCORE_ENABLE_SMBUS needs a bus master (an I2C master). Provide one in ports/<port>, or\
 turn the driver off - there is no software stand-in for a part on the other end of a bus."
#endif

#include "server/core/worker/worker.h" // The cellblock that holds the state of this module.
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/smbus/smbus.h"
#include "shared/crc/crc.h" // PROTOCORE_CRC8_SMBUS: the PEC polynomial, host-tested in test_crc

// Two address bytes, a command, a count, the block, and the PEC: the longest byte sequence any
// shape puts on the wire or checksums.
#define PROTOCORE_SMBUS_FRAME_MAX (3u + 1u + PROTOCORE_SMBUS_BLOCK_MAX + 1u)

// All SMBus state, owned by one instance (internal linkage): whether the Packet Error Code is on,
// and the bus frame. Each transaction builds its bytes in place in the frame. A block write is the
// widest transaction on the wire.
typedef struct
{
    embed_bool pec;
    embed_u8 frame[PROTOCORE_SMBUS_FRAME_MAX];
} SmbusCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SMBUS_OFF_CTX 0u
EMBED_STATIC_ASSERT(SMBUS_OFF_CTX + EMBED_SIZEOF(SmbusCtx) <= PROTOCORE_SMBUS_BORROW,
                    "PROTOCORE_SMBUS_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock gives each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(SMBUS_OFF_CTX % EMBED_ALIGNOF(SmbusCtx) == 0,
                    "SMBUS_OFF_CTX is not a multiple of alignof(SmbusCtx) - SMBUS_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define SMBUS_CTX(w)                                                                                                   \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const SmbusCtx *)(const void *)((w) + SMBUS_OFF_CTX),                                       \
        default: (SmbusCtx *)(void *)((w) + SMBUS_OFF_CTX))

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SMBUS_BORROW persistent bytes
} SmbusOwnCtx;
static SmbusOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(smbus_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SMBUS_BORROW));
LocusCarcerum(smbus_span_site, MMGR_MINIMUM_SECURITY(smbus_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_smbus_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_plain_persist_from(&smbus_span_site.smbus_span_cells, PROTOCORE_SMBUS_BORROW);
    }
    return s_own.borrow;
}

embed_u8 protocore_smbus_addr_byte(const embed_u8 *work, embed_u8 addr, embed_u8 rw)
{
    (void)work;

    return (embed_u8)(((addr & 0x7Fu) << 1) | (rw & 1u));
}

// The register a PEC starts from.
static embed_u32 pec_begin(void)
{
    CrcV.args.params = &PROTOCORE_CRC8_SMBUS;
    Crc.begin(protocore_smbus_span());
    return CrcV.value;
}

// Fold @p len octets at @p data into the running register @p crc.
static embed_u32 pec_fold(embed_u32 crc, const embed_u8 *data, embed_word len)
{
    CrcV.args.params = &PROTOCORE_CRC8_SMBUS;
    CrcV.args.crc = crc;
    CrcV.args.data = data;
    CrcV.args.len = len;
    Crc.update(protocore_smbus_span());
    return CrcV.value;
}

// The PEC octet a running register finishes to.
static embed_u8 pec_final(embed_u32 crc)
{
    CrcV.args.params = &PROTOCORE_CRC8_SMBUS;
    CrcV.args.crc = crc;
    Crc.final(protocore_smbus_span());
    return (embed_u8)CrcV.value;
}

embed_u8 protocore_smbus_pec_write(const embed_u8 *work, embed_u8 addr, const embed_u8 *payload, embed_word len)
{

    embed_u8 smbus_value = Smbus.addr_byte(work, addr, PROTOCORE_SMBUS_WRITE);
    embed_u8 a = smbus_value;
    embed_u32 c = pec_fold(pec_begin(), &a, 1);
    if (payload != EMBED_NULL && len > 0)
    {
        c = pec_fold(c, payload, len);
    }
    smbus_value = pec_final(c);
    return smbus_value;
}

embed_u8 protocore_smbus_pec_read(const embed_u8 *work, embed_u8 addr, const embed_u8 *sent, embed_word sent_len,
                                  const embed_u8 *got, embed_word got_len)
{
    // SMBus 3.1 section 6.4: the PEC covers each byte of the message. A read with no write half, as Receive Byte in
    // section 6.5.4, puts the read address byte on the wire and no write address byte.
    embed_u32 crc = pec_begin();
    if (sent != EMBED_NULL && sent_len > 0u)
    {
        const embed_u8 write_address = Smbus.addr_byte(work, addr, PROTOCORE_SMBUS_WRITE);
        crc = pec_fold(crc, &write_address, 1u);
        crc = pec_fold(crc, sent, sent_len);
    }
    const embed_u8 read_address = Smbus.addr_byte(work, addr, PROTOCORE_SMBUS_READ);
    crc = pec_fold(crc, &read_address, 1u);
    if (got != EMBED_NULL && got_len > 0u)
    {
        crc = pec_fold(crc, got, got_len);
    }
    return pec_final(crc);
}

void protocore_smbus_set_pec(embed_u8 *work, embed_bool on)
{

    SMBUS_CTX(work)->pec = on;
}

embed_bool protocore_smbus_pec_enabled(embed_u8 *work)
{

    return SMBUS_CTX(work)->pec;
}

embed_bool protocore_smbus_begin(const embed_u8 *work)
{
    (void)work;

    return protocore_i2c_begin();
}

// Put @p byte_count composed bytes on the wire, and append the PEC over them when it is on.
static embed_bool smbus_put(embed_u8 *work, embed_u8 addr, embed_word byte_count)
{
    embed_word wire_count = byte_count;
    if (SMBUS_CTX(work)->pec)
    {
        const embed_u8 pec = Smbus.pec_write(work, addr, SMBUS_CTX(work)->frame, byte_count);
        SMBUS_CTX(work)->frame[byte_count] = pec;
        wire_count++;
    }
    return protocore_i2c_write(addr, SMBUS_CTX(work)->frame, wire_count);
}

// The frame holds each fixed transaction that smbus_take reads. Process Call sends three bytes and takes a word and a
// PEC byte. Block Read sends a command byte and takes the count byte, a full block and a PEC byte. Block Process Call
// tests its own count against the frame before it calls.
EMBED_STATIC_ASSERT(3u + 2u + 1u <= PROTOCORE_SMBUS_FRAME_MAX,
                    "PROTOCORE_SMBUS_FRAME_MAX is short of a Process Call with its PEC byte");
EMBED_STATIC_ASSERT(
    1u + 1u + PROTOCORE_SMBUS_BLOCK_MAX + 1u <= PROTOCORE_SMBUS_FRAME_MAX,
    "PROTOCORE_SMBUS_FRAME_MAX is short of a Block Read of PROTOCORE_SMBUS_BLOCK_MAX bytes with its PEC byte");

// Read @p got_len bytes in answer to the @p sent_len bytes already in the frame, and test the PEC after them when it is
// on. The reply goes to frame[sent_len]. Thus the sent bytes and the bytes that came back stay apart for the PEC.
static embed_bool smbus_take(embed_u8 *work, embed_u8 addr, embed_word sent_len, embed_word got_len)
{
    const embed_word read_count = SMBUS_CTX(work)->pec ? got_len + 1u : got_len;
    if (!protocore_i2c_write_read(addr, SMBUS_CTX(work)->frame, sent_len, &SMBUS_CTX(work)->frame[sent_len],
                                  read_count))
    {
        return EMBED_FALSE;
    }
    if (!SMBUS_CTX(work)->pec)
    {
        return EMBED_TRUE;
    }
    const embed_u8 want_pec =
        Smbus.pec_read(work, addr, SMBUS_CTX(work)->frame, sent_len, &SMBUS_CTX(work)->frame[sent_len], got_len);
    return SMBUS_CTX(work)->frame[sent_len + got_len] == want_pec;
}

embed_bool protocore_smbus_quick(embed_u8 *work, embed_u8 addr, embed_u8 rw)
{

    // The direction bit is the whole payload. Thus this is an address cycle only. A quick command
    // carries no PEC, because it has no data bytes for one to cover.
    return (rw & 1u) != 0u ? protocore_i2c_read(addr, SMBUS_CTX(work)->frame, 0u) : protocore_i2c_probe(addr);
}

embed_bool protocore_smbus_send_byte(embed_u8 *work, embed_u8 addr, embed_u8 value)
{

    SMBUS_CTX(work)->frame[0u] = value;
    return smbus_put(work, addr, 1u);
}

embed_bool protocore_smbus_receive_byte(embed_u8 *work, embed_u8 addr, embed_u8 *out)
{
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    // No command goes out. Thus the PEC covers the read address byte and the data alone.
    const embed_word read_count = SMBUS_CTX(work)->pec ? 2u : 1u;
    if (!protocore_i2c_read(addr, SMBUS_CTX(work)->frame, read_count))
    {
        return EMBED_FALSE;
    }
    // The branch computes the PEC. Thus no CRC runs when the PEC is off.
    if (SMBUS_CTX(work)->pec)
    {
        const embed_u8 want_pec = Smbus.pec_read(work, addr, EMBED_NULL, 0u, SMBUS_CTX(work)->frame, 1u);
        if (SMBUS_CTX(work)->frame[1u] != want_pec)
        {
            return EMBED_FALSE;
        }
    }
    *out = SMBUS_CTX(work)->frame[0u];
    return EMBED_TRUE;
}

embed_bool protocore_smbus_write_byte(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u8 value)
{

    SMBUS_CTX(work)->frame[0u] = cmd;
    SMBUS_CTX(work)->frame[1u] = value;
    return smbus_put(work, addr, 2u);
}

embed_bool protocore_smbus_read_byte(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u8 *out)
{
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    SMBUS_CTX(work)->frame[0u] = cmd;
    if (!smbus_take(work, addr, 1u, 1u))
    {
        return EMBED_FALSE;
    }
    *out = SMBUS_CTX(work)->frame[1u];
    return EMBED_TRUE;
}

embed_bool protocore_smbus_write_word(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u16 value)
{

    // Each cast takes one byte of the word, low byte first, as the protocol sends it.
    SMBUS_CTX(work)->frame[0u] = cmd;
    SMBUS_CTX(work)->frame[1u] = (embed_u8)(value & 0xFFu);
    SMBUS_CTX(work)->frame[2u] = (embed_u8)(value >> 8u);
    return smbus_put(work, addr, 3u);
}

embed_bool protocore_smbus_read_word(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u16 *out)
{
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    SMBUS_CTX(work)->frame[0u] = cmd;
    if (!smbus_take(work, addr, 1u, 2u))
    {
        return EMBED_FALSE;
    }
    // The casts widen each byte to the word, and the result fits 16 bits.
    *out = (embed_u16)((embed_u16)SMBUS_CTX(work)->frame[1u] | ((embed_u16)SMBUS_CTX(work)->frame[2u] << 8u));
    return EMBED_TRUE;
}

embed_bool protocore_smbus_write_block(embed_u8 *work, embed_u8 addr, embed_u8 cmd, const embed_u8 *buf, embed_word len)
{
    if (buf == EMBED_NULL || len == 0u || len > PROTOCORE_SMBUS_BLOCK_MAX)
    {
        return EMBED_FALSE;
    }
    SMBUS_CTX(work)->frame[0u] = cmd;
    // The count byte goes in front of the payload. The cast is safe, because the test above bounds len to the block.
    SMBUS_CTX(work)->frame[1u] = (embed_u8)len;
    for (embed_word byte_index = 0u; byte_index < len; byte_index++)
    {
        SMBUS_CTX(work)->frame[2u + byte_index] = buf[byte_index];
    }
    return smbus_put(work, addr, 2u + len);
}

embed_bool protocore_smbus_read_block(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u8 *out, embed_word cap,
                                      embed_word *len)
{
    if (out == EMBED_NULL || len == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    *len = 0u;
    SMBUS_CTX(work)->frame[0u] = cmd;
    // The count arrives before the payload. Thus the driver reads the count first and the payload after it.
    if (!protocore_i2c_write_read(addr, SMBUS_CTX(work)->frame, 1u, &SMBUS_CTX(work)->frame[1u], 1u))
    {
        return EMBED_FALSE;
    }
    const embed_word block_count = SMBUS_CTX(work)->frame[1u];
    if (block_count == 0u || block_count > PROTOCORE_SMBUS_BLOCK_MAX || block_count > cap)
    {
        return EMBED_FALSE;
    }
    if (!smbus_take(work, addr, 1u, block_count + 1u))
    {
        return EMBED_FALSE;
    }
    // frame[1] is the count that the part sends again. The payload follows it.
    for (embed_word byte_index = 0u; byte_index < block_count; byte_index++)
    {
        out[byte_index] = SMBUS_CTX(work)->frame[2u + byte_index];
    }
    *len = block_count;
    return EMBED_TRUE;
}

embed_bool protocore_smbus_process_call(embed_u8 *work, embed_u8 addr, embed_u8 cmd, embed_u16 value, embed_u16 *out)
{
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    // Each cast takes one byte of the word, low byte first, as the protocol sends it.
    SMBUS_CTX(work)->frame[0u] = cmd;
    SMBUS_CTX(work)->frame[1u] = (embed_u8)(value & 0xFFu);
    SMBUS_CTX(work)->frame[2u] = (embed_u8)(value >> 8u);
    if (!smbus_take(work, addr, 3u, 2u))
    {
        return EMBED_FALSE;
    }
    // The casts widen each byte to the word, and the result fits 16 bits.
    *out = (embed_u16)((embed_u16)SMBUS_CTX(work)->frame[3u] | ((embed_u16)SMBUS_CTX(work)->frame[4u] << 8u));
    return EMBED_TRUE;
}

embed_bool protocore_smbus_block_process_call(embed_u8 *work, embed_u8 addr, embed_u8 cmd, const embed_u8 *buf,
                                              embed_word len, embed_u8 *out, embed_word cap, embed_word *out_len)
{
    if (buf == EMBED_NULL || out == EMBED_NULL || out_len == EMBED_NULL || len == 0u || len > PROTOCORE_SMBUS_BLOCK_MAX)
    {
        return EMBED_FALSE;
    }
    *out_len = 0u;
    SMBUS_CTX(work)->frame[0u] = cmd;
    // The cast is safe, because the test above bounds len to the block.
    SMBUS_CTX(work)->frame[1u] = (embed_u8)len;
    for (embed_word byte_index = 0u; byte_index < len; byte_index++)
    {
        SMBUS_CTX(work)->frame[2u + byte_index] = buf[byte_index];
    }
    const embed_word sent_len = 2u + len;
    // The reply opens with its own count byte. Thus the driver reads it before the payload that it sizes.
    if (!protocore_i2c_write_read(addr, SMBUS_CTX(work)->frame, sent_len, &SMBUS_CTX(work)->frame[sent_len], 1u))
    {
        return EMBED_FALSE;
    }
    // The count byte, the payload and the PEC byte must fit the frame after the sent bytes.
    const embed_word block_count = SMBUS_CTX(work)->frame[sent_len];
    if (block_count == 0u || block_count > PROTOCORE_SMBUS_BLOCK_MAX || block_count > cap ||
        sent_len + block_count + 2u > EMBED_SIZEOF(SMBUS_CTX(work)->frame))
    {
        return EMBED_FALSE;
    }
    if (!smbus_take(work, addr, sent_len, block_count + 1u))
    {
        return EMBED_FALSE;
    }
    for (embed_word byte_index = 0u; byte_index < block_count; byte_index++)
    {
        out[byte_index] = SMBUS_CTX(work)->frame[sent_len + 1u + byte_index];
    }
    *out_len = block_count;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_SMBUS
