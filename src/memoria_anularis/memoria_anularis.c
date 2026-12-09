/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file memoria_anularis.c
 * @brief Power-of-two byte ring, a segment view over the same bytes, and loculus keepouts.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note The definition of the state positioned into mmgr_ring is here and nowhere else, and so the public surface
 * carries no layout.
 * @note head, tail, claimed, released, gratis and pinned are atomic. The spans and the sizes are plain.
 * @note A move across the wrap is two runs through ring_move, never a walk over single bytes.
 * @note ring_move and ring_loculus_bit have their definitions here and mmgr_ring_span in the header. The module
 *       reaches one other module: memor.set zeroes the keepout table at the start of a ring.
 */
#include "memoria_anularis/memoria_anularis.h"

#include "embed_atomic.h"
#include "memoria_operor/memoria_operor.h"

/**
 * @brief Bytes the mover steps at a time: 8 at EMBED_WORD_BITS 64 or more, 4 at 32 or more, 2 otherwise.
 */
#if EMBED_WORD_BITS >= 64
#define RING_STEP 8
#elif EMBED_WORD_BITS >= 32
#define RING_STEP 4
#else
#define RING_STEP 2
#endif

/**
 * @brief The unsigned type RING_STEP bytes wide.
 *
 * @note Named once here so ring_raw_word below, and the pointers ring_move walks through it, follow
 *       the build's step width, and none of them names a fixed type.
 */
#if RING_STEP >= 8
typedef embed_u64 ring_step_word;
#elif RING_STEP >= 4
typedef embed_u32 ring_step_word;
#else
typedef embed_u16 ring_step_word;
#endif

/**
 * @brief The unaligned view of one step, which both of ring_move's walk pointers go through.
 *
 * @note A ring offset is any byte, and so neither side counts as aligned. EMBED_RAW_TYPE lets the
 *       uint8_t pointers ring_move receives walk at this width.
 */
EMBED_RAW_TYPE(ring_step_word, ring_raw_word);

/**
 * @brief The first unaligned view the tail narrows to, four bytes wide.
 *
 * @note A tail is shorter than one step. So a view of its own carries it, and not a step
 *       that would reach past what the caller gave.
 * @note Reached only at a RING_STEP of 8. A narrower step never leaves four bytes over.
 */
EMBED_RAW_TYPE(embed_u32, ring_raw_u32);

/**
 * @brief The unaligned view below it, two bytes wide.
 *
 * @note Reached at a RING_STEP of 4 or more.
 * @note The byte rung under this one needs no view of its own, since a byte carries no alignment to
 *       relax and already aliases anything.
 */
EMBED_RAW_TYPE(embed_u16, ring_raw_u16);

/**
 * @brief Builds the mask of the lowest bit_count_ bits of type Type_.
 *
 * @param[in] Type_      Unsigned type of the mask.
 * @param[in] bit_count_ Bits to set.
 * @param[in] width_     Width of Type_ in bits.
 * @return               A Type_ with its low bit_count_ bits set.
 * @note A bit_count_ at the full width is the case a shift cannot express, and so the complement
 *       answers it instead. A bit_count_ of 0 falls out of the shift, and so neither end needs a test of
 *       its own.
 * @warning bit_count_ appears twice in the expansion. An argument with a side effect runs
 *          twice whenever the shift builds the mask.
 */
#define RING_LOW_MASK(Type_, bit_count_, width_)                                                                       \
    (((bit_count_) >= (width_)) ? (Type_) ~(Type_)0 : (Type_)(((Type_)(((Type_)1) << (bit_count_))) - (Type_)1))

/**
 * @brief Copies two words at offset offset_ of the mover's walk pointers.
 *
 * @param[in] offset_ First of the two word offsets.
 * @note Reads dest_word and src_word from the scope around it, and so the cascade below reads as widths
 *       alone.
 * @warning offset_ appears four times in the expansion. An argument with a side effect runs
 *          four times.
 * @warning Both offsets must lie inside the words dest_word and src_word walk over, and nothing here
 *          bounds them. ring_move retains them there: it takes a rung only when the word count left
 *          has that bit set.
 */
#define RING_COPY_2(offset_)                                                                                           \
    dest_word[(offset_)] = src_word[(offset_)];                                                                        \
    dest_word[(offset_) + 1] = src_word[(offset_) + 1]

/**
 * @brief Copies four words at offset offset_, as two runs of two.
 *
 * @param[in] offset_ First of the four word offsets.
 * @note Carries both of RING_COPY_2's warnings. offset_ reaches the expansion eight times through
 *       the two runs, and ring_move bounds the four offsets, not this.
 */
#define RING_COPY_4(offset_)                                                                                           \
    RING_COPY_2(offset_);                                                                                              \
    RING_COPY_2((offset_) + 2)

/**
 * @brief Copies eight words at offset offset_, as two runs of four.
 *
 * @param[in] offset_ First of the eight word offsets.
 * @note Carries the same two warnings down the cascade. offset_ reaches the expansion sixteen times,
 *       and ring_move bounds the eight offsets, not this.
 */
#define RING_COPY_8(offset_)                                                                                           \
    RING_COPY_4(offset_);                                                                                              \
    RING_COPY_4((offset_) + 4)

/**
 * @brief Carries bytes_ bytes of the tail through type Type_ when the tail still holds that many.
 *
 * @param[in] Type_  Type bytes_ wide the copy goes through, an unaligned view above one byte.
 * @param[in] bytes_ Bytes this rung carries, always a single bit.
 * @note Reads dest_byte, src_byte and remainder from the scope around it, and so the cascade reads as
 *       widths alone.
 * @note One rung per bit of remainder, and so each runs at max once. Together they carry every tail
 *       exactly, with no access past the bytes the caller gave.
 * @warning bytes_ appears three times in the expansion. An argument with a side effect runs
 *          three times.
 */
#define RING_TAIL(Type_, bytes_)                                                                                       \
    if ((remainder & (bytes_)) != 0u)                                                                                  \
    {                                                                                                                  \
        *(Type_ *)dest_byte = *(const Type_ *)src_byte;                                                                \
        dest_byte += (bytes_);                                                                                         \
        src_byte += (bytes_);                                                                                          \
    }

/**
 * @brief Moves bytes bytes from src to dst at any alignment.
 *
 * @param[out] dst   Destination [BORROWS].
 * @param[in]  src   Source [BORROWS].
 * @param[in]  bytes Bytes to move.
 * @note Steps whole words, then narrows through half a step at a time for the tail. A tail of
 *       seven bytes is three accesses and not seven and none of them is a single byte twice.
 * @note Both sides go through the unaligned view. A ring offset is any byte, and so neither pointer can
 *       walk to a boundary first with no per-byte head put back.
 * @note Every access lies inside bytes. The tail narrows instead of a mask over a whole step. So
 *       neither region needs room past what the caller gave, and the destination only takes writes,
 *       never reads.
 * @warning The two regions must not overlap.
 */
EMBED_HOST_DEVICE EMBED_INLINE void ring_move(uint8_t *dst, const uint8_t *src, size_t bytes)
{
    // Explicit casts put the step at size_t, which holds the divide and the multiply in the type bytes
    // arrives in and not the int RING_STEP expands to
    size_t words = bytes / (size_t)RING_STEP;
    const size_t remainder = bytes - (words * (size_t)RING_STEP);
    // Explicit casts take the byte pointers to the unaligned word view the loop below steps through.
    // That leaves a step at an address of any alignment legal
    ring_raw_word *dest_word = (ring_raw_word *)dst;
    const ring_raw_word *src_word = (const ring_raw_word *)src;

    // Here and in the three rungs below, the two pointers and the word count left step on lines
    // of their own after the copy. So none of them is a side effect inside the macro that copied
    while (words >= 8u)
    {
        RING_COPY_8(0);
        dest_word += 8;
        src_word += 8;
        words -= 8u;
    }
    if ((words & 4u) != 0u)
    {
        RING_COPY_4(0);
        dest_word += 4;
        src_word += 4;
    }
    if ((words & 2u) != 0u)
    {
        RING_COPY_2(0);
        dest_word += 2;
        src_word += 2;
    }
    if ((words & 1u) != 0u)
    {
        dest_word[0] = src_word[0];
        dest_word += 1;
        src_word += 1;
    }

    // Explicit casts bring the walked pointers back to bytes for the narrow tail below
    uint8_t *dest_byte = (uint8_t *)dest_word;
    const uint8_t *src_byte = (const uint8_t *)src_word;

#if RING_STEP >= 8
    RING_TAIL(ring_raw_u32, 4u)
#endif
#if RING_STEP >= 4
    RING_TAIL(ring_raw_u16, 2u)
#endif
    RING_TAIL(uint8_t, 1u)
}

/**
 * @brief A word with 1 in every octet, which is 0x0101...01.
 *
 * @note A per-octet count times this sums every octet into the top one.
 */
#define RING_ONES ((embed_word)(((embed_word) ~(embed_word)0) / 0xFFu))

/**
 * @brief A word with 0x55 in every octet, which pairs the bits for the first fold.
 */
#define RING_PAIRS ((embed_word)(((embed_word) ~(embed_word)0) / 3u))

/**
 * @brief A word with 0x33 in every octet, which pairs the counts for the second fold.
 */
#define RING_QUADS ((embed_word)(((embed_word) ~(embed_word)0) / 5u))

/**
 * @brief A word with 0x0F in every octet, which holds each octet's count after the third fold.
 */
#define RING_OCTETS ((embed_word)(((embed_word) ~(embed_word)0) / 17u))

/**
 * @brief Counts the zero bits below the lowest set bit of mask.
 *
 * @param[in] mask Value to measure.
 * @return         Trailing zero count, 0 through EMBED_WORD_BITS.
 * @note The lowest set bit, isolated and with one taken off, leaves exactly that many bits set. So the
 *       trailing zero count is a population count.
 * @note The count folds in place a lane at a time. Then one multiply sums every octet into the top
 *       one, which the final shift reads out. Every constant derives from the word, and so the same
 *       four steps run at any width.
 * @note No step branches on the value.
 * @warning A mask of 0 returns EMBED_WORD_BITS. anular_loculus_next, the one caller, tests for an
 *          empty mask first.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword ring_trail(embed_word mask)
{
    // Explicit casts hold the two's complement negation, the one taken off and the subtraction all at
    // embed_word. The first isolates the lowest set bit, and one taken off it leaves the trailing
    // zeros as set bits
    embed_word folded = (embed_word)((mask & (embed_word)(0u - mask)) - (embed_word)1);

    // Explicit casts hold each fold at embed_word: pairs, then quads, then whole octets
    folded = (embed_word)(folded - ((folded >> 1) & RING_PAIRS));
    folded = (embed_word)((folded & RING_QUADS) + ((folded >> 2) & RING_QUADS));
    folded = (embed_word)((folded + (folded >> 4)) & RING_OCTETS);
    // Explicit casts hold the sum multiply at embed_word, then take the top octet it lands the
    // whole count in into the embed_iword this returns
    return (embed_iword)((embed_word)(folded * RING_ONES) >> (EMBED_WORD_BITS - 8u));
}

/**
 * @brief The whole ring state, positioned into the caller's mmgr_ring storage.
 *
 * @warning Reached by a cast of mmgr_ring::opaque. The assertion below checks it fits inside.
 */
typedef struct
{
    uint8_t *buf;                /**< Ring bytes [BORROWS]. */
    size_t capacity;             /**< Bytes at buf, always a power of two. */
    size_t segment_count;        /**< Segments in the ring, a power of two. */
    size_t segment_bytes;        /**< Bytes per segment, as given or capacity divided by segment_count. */
    embed_atomic_usize head;     /**< Write position, advanced by the producer. */
    embed_atomic_usize tail;     /**< Read position, advanced by the consumer. */
    embed_atomic_usize claimed;  /**< Segments the producer filled, a count that only rises. */
    embed_atomic_usize released; /**< Segments the consumer released, a count that only rises. */
    embed_atomic_word gratis;    /**< One bit per loculus, set while that loculus is free to take. */
    embed_atomic_word pinned;    /**< One bit per loculus, set while it still owns bytes in flight. */
    /**
     * @brief Region each pinned loculus retains out, recorded at the hold.
     *
     * @note Sized to one entry when MMGR_RING_LOCULI is 0, since C has no zero-length array. That
     *       entry is unreachable, since ring_loculus_bit and anular_loculus_keepout both refuse every
     *       index then.
     * @note The buf an entry records points at the caller's region. The ring neither writes through
     *       it nor frees it, and it must outlive the hold [BORROWS].
     */
    mmgr_ring_span keepout[(MMGR_RING_LOCULI > 0u) ? MMGR_RING_LOCULI : 1u];
} RingState;

EMBED_STATIC_ASSERT(sizeof(RingState) <= sizeof(mmgr_ring),
                    "MMGR_RING_WORDS is short: a consumer cannot declare room for the ring");

/**
 * @brief Arguments for every backend in this file, grouped by the calls that read them.
 *
 * @note Each backend reads one group. EMBED_CALL zeroes the members the caller omits.
 * @note Not a mirror of AnularisCfg. RING_S turns that type's ring into the state pointer here. Its
 *       buf, capacity and segment_count have no counterpart, since mmgr_anular_init is a plain
 *       function that reads AnularisCfg and builds none of these.
 */
typedef struct
{
    RingState *state;   /**< Ring state to act on [BORROWS]. */
    uint8_t *dst;       /**< Destination for read, read_byte and peek [BORROWS]. */
    const uint8_t *src; /**< Bytes put writes, or the region loculus_hold records [BORROWS]. */
    size_t bytes;       /**< Byte count the call moves or records. */
    size_t offset;      /**< Offset ahead of the tail that peek starts at. */
    size_t index;       /**< Loculus or segment the call acts on. */
    embed_word mask;    /**< Mask loculus_next picks the lowest set bit of. */
    size_t *out_index;  /**< Segment index seg_next and seg_front write into [BORROWS]. */
} AnularisCtx;

/**
 * @brief Reads the ring state out of the caller's opaque storage.
 *
 * @param[in] ring Ring storage the caller declared [BORROWS].
 * @return         The state positioned into it [BORROWS].
 * @note The cast goes through void *. mmgr_ring aligns opaque to size_t.
 * @warning The state is only valid after mmgr_anular_init returned EMBED_TRUE for this ring.
 * @warning That alignment is size_t at max, and so the cast holds only while no member of RingState
 *          needs a stricter one. The assertion below the type checks its size, and nothing checks
 *          this.
 */
EMBED_HOST_DEVICE EMBED_INLINE RingState *ring_of(mmgr_ring *ring)
{
    return (RingState *)(void *)ring->opaque;
}

/**
 * @brief Returns the bit that names loculus index, or 0 when index names none.
 *
 * @param[in] index Loculus index.
 * @return          The bit, or 0.
 * @note The bound is here and not at each call site. A shift past the word never happens.
 * @note An out-of-range loculus names nothing, and so it reads as pinned and is never passed out.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word ring_loculus_bit(size_t index)
{
#if MMGR_RING_LOCULI == 0u
    // A build with no loculi names none, and so the bound below would compare against zero and always hold
    (void)index;
    return (embed_word)0;
#else
    if (index >= (size_t)MMGR_RING_LOCULI)
    {
        return (embed_word)0;
    }
    // Explicit casts build the loculus bit at embed_word width, as the masks it tests against
    return (embed_word)((embed_word)1 << index);
#endif
}

/**
 * @brief Returns every loculus below MMGR_RING_LOCULI, as a mask.
 *
 * @return The mask.
 * @note Full width when the loculus count fills the word, the case a shift could not build.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word ring_loculus_all(void)
{
    // Explicit casts put the declared count and the ceiling at size_t, the one type RING_LOW_MASK
    // compares them in
    return RING_LOW_MASK(embed_word, (size_t)MMGR_RING_LOCULI, (size_t)MMGR_RING_LOCULI_MAX);
}

/**
 * @brief How a move of wanted bytes from a ring offset divides across the wrap.
 */
typedef struct
{
    size_t bytes;       /**< Bytes the move will actually carry. */
    size_t before_wrap; /**< Bytes of that before the end of the buffer. */
} RingRun;

/**
 * @brief Divides a move at the end of the buffer.
 *
 * @param[in] state  Ring state [BORROWS].
 * @param[in] offset Ring offset to start from.
 * @param[in] wanted Bytes the caller asked for.
 * @return           The count to carry and how much of it precedes the wrap.
 * @note Both directions divide the same way, and so the arithmetic lives here once.
 * @warning wanted stops at the capacity. Two runs cannot express more than one lap. A larger
 *          count would take the second run past the end of the buffer.
 * @warning offset has no clamp. The room ahead of it is the capacity minus offset. An offset at or
 *          past the capacity wraps that subtraction and the first run then reaches past the buffer.
 *          What holds it instead is that every cursor that reaches here is one the ring retains
 *          wrapped.
 */
EMBED_HOST_DEVICE EMBED_INLINE RingRun ring_run(const RingState *state, size_t offset, size_t wanted)
{
    const size_t bytes = (wanted > state->capacity) ? state->capacity : wanted;
    const size_t room = state->capacity - offset;
    RingRun run;

    run.bytes = bytes;
    run.before_wrap = (room < bytes) ? room : bytes;
    return run;
}

/**
 * @brief Moves want bytes out of the ring from offset at, in at max two runs.
 *
 * @param[in]  state  Ring state [BORROWS].
 * @param[in]  offset Ring offset to start from.
 * @param[out] dst    Destination [BORROWS].
 * @param[in]  wanted Bytes to move.
 * @return            The offset one past the bytes moved, wrapped.
 * @note The first pass stops at the end of the buffer and the second takes whatever wrapped. So the
 *       wrap costs one extra pass and not a test on every byte.
 * @note A loop and not a pass and a guarded second one, and so the mover comes out once instead of
 *       twice. Two copies of it make this entry too large to inline well, which costs far more than
 *       the loop does.
 * @warning dst must hold wanted bytes, or the capacity of them when wanted is larger. It must not
 *          lie inside the ring's own bytes, the non-overlap ring_move requires. Nothing checks
 *          either.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t ring_move_out(const RingState *state, size_t offset, uint8_t *dst, size_t wanted)
{
    const RingRun run = ring_run(state, offset, wanted);
    size_t done = 0u;
    size_t from = offset;
    size_t bytes = run.before_wrap;

    while (done < run.bytes)
    {
        ring_move(dst + done, &state->buf[from], bytes);
        done += bytes;
        // The second pass starts at the buffer's first byte and carries whatever wrapped
        from = 0u;
        bytes = run.bytes - done;
    }
    return MMGR_RING_WRAP(offset + run.bytes, state->capacity);
}

/**
 * @brief Moves want bytes into the ring at offset at, in at max two runs.
 *
 * @param[in,out] state  Ring state [BORROWS].
 * @param[in]     offset Ring offset to start at.
 * @param[in]     src    Source bytes [BORROWS].
 * @param[in]     wanted Bytes to move.
 * @return               The offset one past the bytes moved, wrapped.
 * @note The mirror of ring_move_out, and the reason a fill and a drain cost the same per byte.
 * @warning src must hold wanted bytes, or the capacity of them when wanted is larger. It must not
 *          lie inside the ring's own bytes, the non-overlap ring_move requires. Nothing checks
 *          either.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t ring_move_in(RingState *state, size_t offset, const uint8_t *src, size_t wanted)
{
    const RingRun run = ring_run(state, offset, wanted);
    size_t done = 0u;
    size_t to = offset;
    size_t bytes = run.before_wrap;

    while (done < run.bytes)
    {
        ring_move(&state->buf[to], src + done, bytes);
        done += bytes;
        // The second pass starts at the buffer's first byte and carries whatever wrapped
        to = 0u;
        bytes = run.bytes - done;
    }
    return MMGR_RING_WRAP(offset + run.bytes, state->capacity);
}

/**
 * @brief Returns the readable bytes between two cursors already in hand.
 *
 * @param[in] head     Head the caller read.
 * @param[in] tail     Tail the caller read.
 * @param[in] capacity Ring size.
 * @return             Distance from tail to head, wrapped into the ring.
 * @note Takes the cursors and not the ring. A caller with one of them from its own load
 *       reaches the same arithmetic without reading it twice.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t ring_used(size_t head, size_t tail, size_t capacity)
{
    return MMGR_RING_WRAP(head - tail, capacity);
}

/**
 * @brief Returns the writable bytes between two cursors already in hand.
 *
 * @param[in] head     Head the caller read.
 * @param[in] tail     Tail the caller read.
 * @param[in] capacity Ring size.
 * @return             capacity minus one, minus the readable bytes.
 * @note One byte stays back so a full ring and an empty one never share a cursor pair.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t ring_free(size_t head, size_t tail, size_t capacity)
{
    return (capacity - 1u) - ring_used(head, tail, capacity);
}

/**
 * @brief Returns the bytes the consumer may still read.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         Distance from tail to head, wrapped into the ring.
 * @warning The reads of the head and the tail come one after the other, and this is only a snapshot. A
 *          producer may add more between the two loads, or after both.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t anular_available(const AnularisCtx *args)
{
    return ring_used(EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->head),
                     EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->tail),
                     args->state->capacity);
}

/**
 * @brief Returns the bytes the producer may still write.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         The capacity minus one, minus the readable bytes.
 * @warning The reads of the head and the tail come one after the other, and this is only a snapshot. A
 *          consumer may free more between the two loads, or after both.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t anular_vacant(const AnularisCtx *args)
{
    return ring_free(EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->head),
                     EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->tail),
                     args->state->capacity);
}

/**
 * @brief Takes one byte from the tail and advances past it.
 *
 * @param[in,out] args Ring and the destination byte [BORROWS].
 * @return             EMBED_TRUE when a byte came out, EMBED_FALSE when the ring was empty.
 * @note Writes through args->dst only on the EMBED_TRUE path. An empty ring leaves it untouched.
 * @warning args->dst must be writable for one byte, and nothing here checks it.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool anular_read_byte(const AnularisCtx *args)
{
    const size_t tail = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->tail);

    if (tail == EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->head))
    {
        return EMBED_FALSE;
    }
    *args->dst = args->state->buf[tail];
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &args->state->tail,
               .value = MMGR_RING_WRAP(tail + 1u, args->state->capacity));
    return EMBED_TRUE;
}

/**
 * @brief Takes up to args->bytes into args->dst and advances the tail once at the end.
 *
 * @param[in,out] args Ring, destination and the max to take [BORROWS].
 * @return             Bytes actually taken.
 * @note Publishes the tail once, after the move, and not per byte.
 * @warning args->dst must be writable for as many bytes as this takes, which is at max
 *          args->bytes, and nothing here checks it.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t anular_read(const AnularisCtx *args)
{
    const size_t tail = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->tail);
    const size_t have =
        ring_used(EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->head), tail,
                  args->state->capacity);
    const size_t bytes = (have < args->bytes) ? have : args->bytes;

    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &args->state->tail,
               .value = ring_move_out(args->state, tail, args->dst, bytes));
    return bytes;
}

/**
 * @brief Copies args->bytes out of the ring from args->offset past the tail, and leaves the tail
 *        alone.
 *
 * @param[in,out] args Ring, destination, byte count and start offset [BORROWS].
 * @warning Copies args->bytes regardless of whether that many are available.
 * @warning ring_run holds the count at the capacity. A request above it copies the capacity
 *          alone.
 * @warning args->dst must be writable for the bytes copied, and nothing here checks it.
 */
EMBED_HOST_DEVICE EMBED_INLINE void anular_peek(const AnularisCtx *args)
{
    const size_t at = MMGR_RING_WRAP(
        EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->tail) + args->offset,
        args->state->capacity);

    (void)ring_move_out(args->state, at, args->dst, args->bytes);
}

/**
 * @brief Advances the tail past args->bytes.
 *
 * @param[in,out] args Ring and the byte count to drop [BORROWS].
 * @warning Advances whether or not that many arrived. A count past the readable bytes puts the
 *          tail beyond the head, and anular_available then reports the capacity less the overshoot
 *          and not nothing.
 */
EMBED_HOST_DEVICE EMBED_INLINE void anular_consume(const AnularisCtx *args)
{
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &args->state->tail,
               .value = MMGR_RING_WRAP(
                   EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->tail) +
                       args->bytes,
                   args->state->capacity));
}

/**
 * @brief Writes args->bytes of args->src into the ring, or refuses the whole span.
 *
 * @param[in,out] args Ring, the bytes to write and their count [BORROWS].
 * @return             EMBED_TRUE when the span went in, EMBED_FALSE when it would not fit.
 * @note The head stays local across the move and publishes once, and so no half span is visible.
 * @warning args->src must be readable for args->bytes, and nothing here checks it.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool anular_put(const AnularisCtx *args)
{
    const size_t head = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->head);

    if (args->bytes >
        ring_free(head, EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->tail),
                  args->state->capacity))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &args->state->head,
               .value = ring_move_in(args->state, head, args->src, args->bytes));
    return EMBED_TRUE;
}

/**
 * @brief Returns the segments filled and not yet released.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         The distance between the two counters.
 * @warning The reads of the two counters come one after the other, and so the answer is only a snapshot. A
 *          publish or a release may land between the reads, or after both.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t anular_seg_inflight(const AnularisCtx *args)
{
    return EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->claimed) -
           EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->released);
}

/**
 * @brief Passes back the segment a counter names, when its side says one is there.
 *
 * @param[in,out] args         Ring, and where to write the index [BORROWS].
 * @param[in]     cursor       Counter that names the segment.
 * @param[in]     have_segment Whether the caller's side has a segment to give.
 * @return                     have_segment, and args->out_index is only written when it holds.
 * @note Both ends reduce to this. The counter wraps into range and reports, and only the test for
 *       whether a segment exists differs. So each end retains its own and passes the answer down.
 * @warning args->out_index must be writable whenever have_segment holds, and nothing here checks it.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool ring_seg_pick(const AnularisCtx *args, size_t cursor, embed_bool have_segment)
{
    if (!have_segment)
    {
        return EMBED_FALSE;
    }
    *args->out_index = cursor & (args->state->segment_count - 1u);
    return EMBED_TRUE;
}

/**
 * @brief Reports the index of the segment the producer fills next.
 *
 * @param[in,out] args Ring, and where to write the index [BORROWS].
 * @return             EMBED_TRUE with the index in args->out_index, EMBED_FALSE when every segment is
 *                     in flight.
 * @note Writes through args->out_index only when it returns EMBED_TRUE.
 * @note A EMBED_FALSE can go stale the moment the consumer releases a segment. A EMBED_TRUE cannot,
 *       since releases only make room.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool anular_seg_next(const AnularisCtx *args)
{
    const size_t claimed =
        EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->claimed);
    // Read into a local and not inside the call: cl's C11 atomics misparse a load passed as a _Bool argument
    const size_t released =
        EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->released);

    return ring_seg_pick(args, claimed, (claimed - released) < args->state->segment_count);
}

/**
 * @brief Advances one of the segment counters by one.
 *
 * @param[in,out] counter Counter to advance [BORROWS].
 * @note A publish and a release are the same step on opposite counters, and so both reach this.
 * @note One side owns each counter, and so the read and the write need no atomicity between them.
 */
EMBED_HOST_DEVICE EMBED_INLINE void ring_bump(embed_atomic_usize *counter)
{
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = counter,
               .value = EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = counter) + 1u);
}

/**
 * @brief Makes the filled segment visible to the consumer.
 *
 * @param[in,out] args Ring to advance [BORROWS].
 * @note Only the producer calls this, as lets ring_bump read and write claimed as two
 *       steps.
 * @warning Advances whether or not a segment filled. A publish with no anular_seg_next to
 *          match puts more in flight than the ring holds, and that call then refuses until
 *          releases catch up.
 */
EMBED_HOST_DEVICE EMBED_INLINE void anular_seg_publish(const AnularisCtx *args)
{
    ring_bump(&args->state->claimed);
}

/**
 * @brief Reports the index of the segment the consumer takes next.
 *
 * @param[in,out] args Ring, and where to write the index [BORROWS].
 * @return             EMBED_TRUE with the index in args->out_index, EMBED_FALSE when none is in
 *                     flight.
 * @note Writes through args->out_index only when it returns EMBED_TRUE.
 * @note A EMBED_FALSE can go stale the moment the producer publishes a segment. A EMBED_TRUE cannot,
 *       since publishes only add.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool anular_seg_front(const AnularisCtx *args)
{
    const size_t released =
        EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->released);
    // Read into a local and not inside the call: cl's C11 atomics misparse a load passed as a _Bool argument
    const size_t claimed =
        EMBED_CALL(embed_atomic_usize_table.load, EmbedAtomicUsizeLoadCfg, .word = &args->state->claimed);

    return ring_seg_pick(args, released, claimed != released);
}

/**
 * @brief Frees the front segment.
 *
 * @param[in,out] args Ring to advance [BORROWS].
 * @note Only the consumer calls this, as lets ring_bump read and write released as two
 *       steps.
 * @warning Advances whether or not a segment was in flight. A release with no anular_seg_front to
 *          match wraps the subtraction in anular_seg_inflight and leaves anular_seg_front with a
 *          segment on offer that never filled.
 */
EMBED_HOST_DEVICE EMBED_INLINE void anular_seg_release(const AnularisCtx *args)
{
    ring_bump(&args->state->released);
}

/**
 * @brief Returns the contiguous span of segment args->index.
 *
 * @param[in] args Ring and the segment index [BORROWS].
 * @return         Its first byte inside the ring buffer [BORROWS].
 * @note The span runs for segment_bytes, which mmgr_anular_init set to the size it received, or else to
 *       the capacity divided by the segment_count it received.
 * @warning Nothing checks args->index against segment_count here or anywhere below. An index at or
 *          past that count multiplies past the buffer and the pointer returned lies outside the
 *          ring's bytes.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint8_t *anular_seg_at(const AnularisCtx *args)
{
    return &args->state->buf[args->index * args->state->segment_bytes];
}

/**
 * @brief Returns the loculi that are free and not pinned.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         The free mask with the pinned ones cleared, bounded to the loculi this build has.
 * @note A loculus is takeable only when it is free and not pinned, and that leaves reuse safe.
 * @warning The reads of the two masks come one after the other, and so this is only a snapshot. A hold
 *          or a drop may land between the loads, or after both. anular_loculus_hold settles that race,
 *          and refuses a loculus another caller took first.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_word anular_loculus_ready(const AnularisCtx *args)
{
    // Explicit cast narrows the atomic word, 32 bits on a 16-bit word, to embed_word. The masks hold only the
    // MMGR_RING_LOCULI loculus bits, which MMGR_RING_LOCULI_MAX holds at EMBED_WORD_BITS
    return (
        embed_word)(EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &args->state->gratis) &
                    ~EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &args->state->pinned) &
                    ring_loculus_all());
}

/**
 * @brief Returns the index of the lowest set bit of args->mask.
 *
 * @param[in] args The mask to pick from [BORROWS].
 * @return         The index, or -1 when args->mask is empty.
 * @note Counts and not scans, and branches on nothing but the empty mask.
 * @note This reads only args->mask. This is the single one backend here that never reaches the ring state.
 * @note The test below is the single one ring_trail asks of its callers. An empty mask reaches it as a
 *       count of EMBED_WORD_BITS and not as no bit at all.
 * @warning The mask passes as given. A bit above the loculi this build has comes back as its
 *          index. That index names no loculus, and anular_loculus_hold refuses it.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_iword anular_loculus_next(const AnularisCtx *args)
{
    // Explicit cast puts the empty test at embed_word, the width that carries the mask
    if (args->mask == (embed_word)0)
    {
        // Explicit cast builds the miss at the signed embed_iword this returns, the one type that
        // holds both an index and a -1
        return (embed_iword)-1;
    }
    return ring_trail(args->mask);
}

/**
 * @brief Takes loculus args->index and records the region it retains out.
 *
 * @param[in,out] args Ring, the loculus, and the region to record [BORROWS].
 * @return             EMBED_TRUE when this caller took the loculus, EMBED_FALSE when args->index names
 *                     none or another caller already holds it.
 * @note The fetch_or is what settles a race between two callers. Whichever finds the bit clear takes
 *       the loculus, and the other sees it already set and fails.
 * @note Records the region only on the EMBED_TRUE path. A refused caller leaves the span alone.
 * @warning An out-of-range args->index names no bit, and so it reads as pinned and is never passed out.
 * @warning The ring retains args->src and anular_loculus_keepout passes it back, and so it must outlive
 *          the hold [BORROWS].
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool anular_loculus_hold(const AnularisCtx *args)
{
    const embed_word bit = ring_loculus_bit(args->index);

    // Explicit cast puts the no-bit test at embed_word, the width ring_loculus_bit answers in
    if (bit == (embed_word)0)
    {
        return EMBED_FALSE;
    }

    // Explicit cast narrows the atomic word, 32 bits on a 16-bit word, to embed_word. The pinned mask holds only
    // loculus bits, which fit EMBED_WORD_BITS
    const embed_word prev = (embed_word)EMBED_CALL(embed_atomic_word_table.fetch_or, EmbedAtomicWordFetchOrCfg,
                                                   .word = &args->state->pinned, .value = bit);

    if ((prev & bit) != 0u)
    {
        return EMBED_FALSE;
    }
    // Explicit casts round the const source through uintptr_t and back to the writable uint8_t * the
    // span holds. So the qualifier goes at the integer and not at a pointer cast, as -Wcast-qual is
    // there to catch. The ring only records the region and never writes through it.
    args->state->keepout[args->index].buf = (uint8_t *)(uintptr_t)args->src;
    args->state->keepout[args->index].bytes = args->bytes;
    args->state->keepout[args->index].read_offset = 0u;
    return EMBED_TRUE;
}

/**
 * @brief Returns the region loculus args->index retains out.
 *
 * @param[in] args Ring and the loculus [BORROWS].
 * @return         The recorded span, or NULL when args->index names none [BORROWS].
 * @note Passed back const. A reader walks it and leaves the ring's own record in place.
 * @note A loculus that was never pinned reads back as the span mmgr_anular_init cleared, a NULL buf and
 *       a bytes of zero.
 * @warning The const covers the span and not the bytes it names. buf comes back as a writable
 *          pointer, though the region reached anular_loculus_hold as const.
 */
EMBED_HOST_DEVICE EMBED_INLINE const mmgr_ring_span *anular_loculus_keepout(const AnularisCtx *args)
{
#if MMGR_RING_LOCULI == 0u
    // A build with no loculi retains nothing out, and so there is no span to hand back and args goes
    // unread. Explicit cast to void is what states that, since an unused parameter is a diagnostic here
    (void)args;
    return NULL;
#else
    if (args->index >= (size_t)MMGR_RING_LOCULI)
    {
        return NULL;
    }
    return &args->state->keepout[args->index];
#endif
}

/**
 * @brief Gives loculus args->index back.
 *
 * @param[in,out] args Ring and the loculus [BORROWS].
 * @note Leaves the recorded span and the bytes alone. A restream can run again.
 * @note Releases what the acquire in anular_loculus_hold took, and so the writes a holder made before the
 *       drop are visible to whoever takes the loculus next.
 * @note An out-of-range args->index names no bit and clears nothing, and a drop of a loculus with
 *       no pin does nothing.
 */
EMBED_HOST_DEVICE EMBED_INLINE void anular_loculus_drop(const AnularisCtx *args)
{
    // Explicit cast retains the complement at embed_word width, as the atomic it clears. The cast to
    // void drops the mask the fetch returns, which this call has no use for
    (void)EMBED_CALL(embed_atomic_word_table.fetch_and, EmbedAtomicWordFetchAndCfg, .word = &args->state->pinned,
                     .value = (embed_word)~ring_loculus_bit(args->index));
}

/**
 * @brief Marks loculus args->index free.
 *
 * @param[in,out] args Ring and the loculus [BORROWS].
 * @note Sets the free bit. The pinned bit is anular_loculus_drop's to clear, and a loculus is takeable
 *       only when it is free and not pinned.
 * @note mmgr_anular_init sets the free bit for every loculus and nothing in this file clears it. So on
 *       a ring that call positioned down this changes nothing.
 * @note An out-of-range args->index names no bit and sets nothing.
 */
EMBED_HOST_DEVICE EMBED_INLINE void anular_loculus_mark(const AnularisCtx *args)
{
    // Explicit cast to void drops the mask the fetch returns, which this call has no use for
    (void)EMBED_CALL(embed_atomic_word_table.fetch_or, EmbedAtomicWordFetchOrCfg, .word = &args->state->gratis,
                     .value = ring_loculus_bit(args->index));
}

/**
 * @brief Lays a fresh ring into args->ring, over the bytes at args->buf.
 *
 * @note Documented at the declaration in memoria_anularis.h.
 */
EMBED_HOST_DEVICE embed_bool mmgr_anular_init(const AnularisCfg *args)
{
    MMGR_ASSERT(args->ring != NULL, "a ring needs storage");
    MMGR_ASSERT(args->buf != NULL, "a ring needs a buffer");

    // Two tests because MMGR_RING_POW2 reports true for a capacity of 0 as well, and so the empty buffer
    // fails on its own. The power of two lets every wrap here be a mask, not a divide. A ring given its
    // segment size streams no bytes, which leaves nothing to wrap
    if ((args->capacity == 0u) || ((args->segment_bytes == 0u) && !MMGR_RING_POW2(args->capacity)))
    {
        return EMBED_FALSE;
    }
    // The same two tests on the segment count, and so ring_seg_pick can wrap a counter by mask. Plus one
    // that retains a segment at a byte or more. A count above the capacity divides to a segment of zero
    if ((args->segment_count == 0u) || !MMGR_RING_POW2(args->segment_count) || (args->segment_count > args->capacity))
    {
        return EMBED_FALSE;
    }
    // Segments of the size given lie inside the capacity, which the divide reads with no product to wrap
    if (args->segment_bytes > (args->capacity / args->segment_count))
    {
        return EMBED_FALSE;
    }

    RingState *const state = ring_of(args->ring);

    state->buf = args->buf;
    // A capacity of one byte holds nothing, as that one byte is the one always reserved. A ring given its
    // segment size has no byte stream for a call to reach, and the bytes it arranges are the segments' alone
    state->capacity = (args->segment_bytes != 0u) ? 1u : args->capacity;
    state->segment_count = args->segment_count;
    state->segment_bytes = (args->segment_bytes != 0u) ? args->segment_bytes : (args->capacity / args->segment_count);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &state->head, .value = 0u);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &state->tail, .value = 0u);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &state->claimed, .value = 0u);
    EMBED_CALL(embed_atomic_usize_table.store, EmbedAtomicUsizeStoreCfg, .word = &state->released, .value = 0u);
    EMBED_CALL(embed_atomic_word_table.store, EmbedAtomicWordStoreCfg, .word = &state->gratis,
               .value = ring_loculus_all());
    EMBED_CALL(embed_atomic_word_table.store, EmbedAtomicWordStoreCfg, .word = &state->pinned, .value = (embed_word)0);
#if (MMGR_RING_LOCULI > 0u) && EMBED_NULL_ZERO_BITS
    // A build with no loculi has one keepout entry that nothing reaches, and so this zeroes none. memor.set zeroes
    // the table: no buffer, no bytes and no offset, since the null pointer of this platform is all zero bits. Zero
    // stores to it in a loop are stores that clang joins into one call to memset
    EMBED_CALL(memor.set, MemoriaCfg, .dst = state->keepout,
               .bytes = (size_t)MMGR_RING_LOCULI * sizeof(state->keepout[0]), .val = 0u);
#elif MMGR_RING_LOCULI > 0u
    // The null pointer of this platform is not all zero bits, and so each span takes EMBED_NULL. Explicit cast puts
    // the declared count at size_t, the type of the index below
    for (size_t index = 0; index < (size_t)MMGR_RING_LOCULI; index++)
    {
        state->keepout[index].buf = EMBED_NULL;
        state->keepout[index].bytes = 0u;
        state->keepout[index].read_offset = 0u;
    }
#endif
    return EMBED_TRUE;
}

/**
 * @brief The state argument every entry point but one forwards.
 *
 * @note Reads args, the entry point's own parameter, and so the table below carries fields alone.
 * @note Valid only inside a EMBED_ENTRY body, which is where that parameter is in scope.
 * @note loculus_next is the entry that leaves it out, since it reads a mask and never the ring.
 */
#define RING_S .state = ring_of(args->ring)

/**
 * @brief Binds this module's four fixed arguments to EMBED_ENTRY.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] name_       Name after the mmgr_anular_ and anular_ prefixes, which the two share.
 * @param[in] ...         Initializers for the AnularisCtx literal, written through args.
 * @note The prefixes and the two structure types are the same for every entry. So their names appear
 *       once here, and the table below states only what each entry differs in.
 * @note The variadic part is the argument pack, never empty, and so no comma has to go.
 */
#define RING_ENTRY(ReturnType_, name_, ...)                                                                            \
    EMBED_ENTRY(mmgr_anular_, anular_, AnularisCtx, AnularisCfg, ReturnType_, name_, __VA_ARGS__)

/**
 * @brief Binds the same four to EMBED_ENTRY_V, for an entry that returns nothing.
 *
 * @param[in] name_ Name after the mmgr_anular_ and anular_ prefixes, which the two share.
 * @param[in] ...   Initializers for the AnularisCtx literal, written through args.
 * @note Separate from RING_ENTRY because a void function cannot return an expression, and so the
 *       two cannot share one body.
 */
#define RING_ENTRY_V(name_, ...) EMBED_ENTRY_V(mmgr_anular_, anular_, AnularisCtx, AnularisCfg, name_, __VA_ARGS__)

/**
 * @brief The public surface, one line per entry point.
 *
 * @note The declaration of each in memoria_anularis.h describes it.
 * @note The fields each line forwards are the ones that entry reads, and EMBED_CALL zeroes the rest.
 * @note mmgr_anular_init is not among them. It checks the sizes and positions the state down, which no
 *       argument pack expresses, and so it is as a plain function above.
 */
RING_ENTRY(size_t, available, RING_S)
RING_ENTRY(size_t, vacant, RING_S)
RING_ENTRY(embed_bool, read_byte, RING_S, .dst = args->dst)
RING_ENTRY(size_t, read, RING_S, .dst = args->dst, .bytes = args->bytes)
RING_ENTRY_V(peek, RING_S, .dst = args->dst, .bytes = args->bytes, .offset = args->offset)
RING_ENTRY_V(consume, RING_S, .bytes = args->bytes)
RING_ENTRY(embed_bool, put, RING_S, .src = args->src, .bytes = args->bytes)
RING_ENTRY(size_t, seg_inflight, RING_S)
RING_ENTRY(embed_bool, seg_next, RING_S, .out_index = args->out_index)
RING_ENTRY_V(seg_publish, RING_S)
RING_ENTRY(embed_bool, seg_front, RING_S, .out_index = args->out_index)
RING_ENTRY_V(seg_release, RING_S)
RING_ENTRY(uint8_t *, seg_at, RING_S, .index = args->index)
RING_ENTRY(embed_word, loculus_ready, RING_S)
RING_ENTRY(embed_iword, loculus_next, .mask = args->mask)
RING_ENTRY(embed_bool, loculus_hold, RING_S, .src = args->src, .bytes = args->bytes, .index = args->index)
RING_ENTRY(const mmgr_ring_span *, loculus_keepout, RING_S, .index = args->index)
RING_ENTRY_V(loculus_drop, RING_S, .index = args->index)
RING_ENTRY_V(loculus_mark, RING_S, .index = args->index)
