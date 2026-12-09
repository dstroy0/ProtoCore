/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file memoria_anularis.h
 * @brief Single-producer, single-consumer byte ring, a segment view over it, and loculus keepouts.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note Nothing of the implementation appears here. mmgr_ring is a run of opaque bytes, and no header
 *       a consumer can reach declares the state positioned into it. That lets the layout change with no
 *       recompile of a consumer against a different struct.
 * @note The caller declares the ring and supplies the bytes; every index, mask and span is the ring's.
 * @note Exactly one producer advances head and exactly one consumer advances tail. So ordering is
 *       all it takes, and no entry takes a lock or a read-modify-write on those two.
 * @note No byte of the ring is ever scrubbed, and a drop leaves the loculus record alone. A
 *       restream can run again. Only mmgr_anular_init clears those records.
 */
#ifndef MMGR_MEMORIA_ANULARIS_H
#define MMGR_MEMORIA_ANULARIS_H

/** @addtogroup mod_anular
 *  @{ */

#include "mmgr.h"

EMBED_BEGIN_DECLS

/**
 * @brief A byte region a pinned loculus retains out: the storage, its extent, and how far a reader got.
 *
 * @note Carried here and not taken from spatium, and so this module reaches nothing outside config.
 */
typedef struct
{
    uint8_t *buf;       /**< First byte of the region [BORROWS]. */
    size_t bytes;       /**< Bytes at buf. */
    size_t read_offset; /**< How far a reader walked it, counted in bytes from buf. */
} mmgr_ring_span;

/**
 * @brief Size of the ring storage a caller declares, counted in size_t units.
 *
 * @note The implementation asserts its state fits inside this. A change there fails a build
 *       and does not run past a caller's object.
 * @note The majority of the state is the keepout array, and so a raise of MMGR_RING_LOCULI grows it and may leave
 *       this short. The assertion below RingState in memoria_anularis.c is the single one that
 *       fails then.
 * @note A build sets this before it includes this header, the same way it sets the loculus count.
 */
#ifndef MMGR_RING_WORDS

#define MMGR_RING_WORDS 40u
#endif

/**
 * @brief Loculi a mask can address, which is one bit per loculus in a machine word.
 *
 * @warning A build that declares more loculi than this has no bit left to name them. Wider masks, or
 *          a scan in their place, is what raises the ceiling. The assertion below fails until one of
 *          those happens.
 */
#define MMGR_RING_LOCULI_MAX EMBED_WORD_BITS

/**
 * @brief Loculi this build reserves, which a build may set before it includes this header.
 *
 * @note The keepout spans are the majority of the ring's state. A build with no use for the loculus view
 *       sets this to 0 and can then lower MMGR_RING_WORDS. This alone shrinks the state. The
 *       storage a caller declares follows MMGR_RING_WORDS alone.
 * @note At 0, mmgr_anular_loculus_ready reports an empty mask, mmgr_anular_loculus_hold refuses every
 *       index, and mmgr_anular_loculus_keepout returns NULL. mmgr_anular_loculus_drop and
 *       mmgr_anular_loculus_mark leave both masks unchanged.
 */
#ifndef MMGR_RING_LOCULI

#define MMGR_RING_LOCULI 8u
#endif

/**
 * @brief Asserts the loculi a build declares fit in one machine word.
 *
 * @note The free and pinned masks are each one embed_word, one bit per loculus. A count past
 *       MMGR_RING_LOCULI_MAX has no bit to sit in. ring_loculus_bit in memoria_anularis.c
 *       builds that bit with a shift, and this bound retains the shift inside the word.
 */
EMBED_STATIC_ASSERT(
    MMGR_RING_LOCULI <= MMGR_RING_LOCULI_MAX,
    "the loculus masks are one machine word; widen them or fall back to a scan past MMGR_RING_LOCULI_MAX");

/**
 * @brief Reports whether count_ is a power of two.
 *
 * @param[in] count_ Count to test, either a byte capacity or a segment count.
 * @return           Non-zero when count_ has at max one bit set.
 * @warning Also reports non-zero for a count_ of 0. mmgr_anular_init tests for 0 on a line of its own.
 * @warning count_ appears twice in the expansion. An argument with a side effect runs twice.
 */
#define MMGR_RING_POW2(count_) (((count_) & ((count_) - 1u)) == 0u)

/**
 * @brief Wraps a ring offset back into a ring of capacity_ bytes.
 *
 * @param[in] index_    Offset to wrap, which can lie past the end of the buffer.
 * @param[in] capacity_ Ring size in bytes, a power of two.
 * @return              index_ masked into the range 0 through capacity_ minus one.
 * @warning Correct only because capacity_ is a power of two, which mmgr_anular_init enforces.
 */
#define MMGR_RING_WRAP(index_, capacity_) ((index_) & ((capacity_) - 1u))

/**
 * @brief Storage a caller declares for one ring, whose contents belong to the implementation.
 *
 * @note EMBED_ALIGN aligns opaque to size_t.
 * @note From mmgr_anular_init onward these bytes hold the buffer that call received, which must
 *       outlive the ring [BORROWS].
 * @warning The bytes carry no layout a consumer can reach. The definition of RingState is in
 *          memoria_anularis.c and nowhere else, and so the mmgr_anular_ entries are the
 *          only way into them.
 */
typedef struct
{
    EMBED_ALIGN(sizeof(size_t)) uint8_t opaque[MMGR_RING_WORDS * sizeof(size_t)]; /**< Private ring state. */
} mmgr_ring;

/**
 * @brief Declares a ring's storage and claims the pool under it.
 *
 * @param[in] name_ Name of the ring.
 * @param[in] pool_ Pool the ring covers, as ParsMemoriaeInternae or ParsMemoriaeExternum declared it
 *                  [BORROWS].
 * @note The claim retains one pool from two sets of records. A pool with a cellblock on it and then a ring
 *       arranged over it carries two sets of records over the same bytes. Each writes with no regard
 *       to the other, and nothing at run time reports it.
 * @note A declaration, because MMGR_PARS_CLAIMED_ONCE emits an enumerator and an enumerator inside a
 *       function body is block scoped. Put at the mmgr_anular_init call it would shadow the
 *       cellblock's and never collide.
 * @note Emits the storage and nothing in it. mmgr_anular_init positions the state into those bytes and
 *       still has to run, since it can refuse the sizes it receives.
 * @note EMBED_PASS_MEMORY gives each pass of nvcc its own ring, as it gives each pass its own pool. A kernel
 *       reaches the ring in device memory, and host code reaches the one in host memory.
 * @warning The pool appears here and again at mmgr_anular_init. Nothing holds those two to the
 *          same pool. A ring declared over one pool and initialized over another compiles.
 */
#define MemoriaAnularis(name_, pool_)                                                                                  \
    MMGR_PARS_CLAIMED_ONCE(pool_);                                                                                     \
    static EMBED_PASS_MEMORY mmgr_ring name_

/**
 * @brief Arguments for every mmgr_anular_ entry, each reading only the members it needs.
 *
 * @note Every entry but mmgr_anular_loculus_next reads ring. mmgr_anular_init reads buf, capacity,
 *       segment_count and segment_bytes on top of it.
 * @note Members left unset are zero, and the entries that ignore them never read them.
 */
typedef struct
{
    mmgr_ring *const ring;      /**< Ring to act on [BORROWS]. */
    uint8_t *const buf;         /**< Ring bytes, taken by mmgr_anular_init [BORROWS]. */
    const size_t capacity;      /**< Bytes at buf, non-zero, a power of two where segment_bytes is unset. */
    const size_t segment_count; /**< Segments to divide the ring into, a power of two no larger than capacity. */
    const size_t segment_bytes; /**< Bytes per segment where set, else capacity divided by segment_count. */
    uint8_t *const dst;         /**< Destination for read, read_byte and peek [BORROWS]. */
    const uint8_t *const src;   /**< Bytes put writes, or the region loculus_hold records [BORROWS]. */
    const size_t bytes;         /**< Byte count the call moves or records. */
    const size_t offset;        /**< Offset ahead of the tail that peek starts at. */
    const size_t index;         /**< Loculus or segment the call acts on. */
    const embed_word mask;      /**< Mask loculus_next picks the lowest set bit of. */
    size_t *const out_index;    /**< Segment index seg_next and seg_front write into [BORROWS]. */
} AnularisCfg;

/**
 * @brief Type of the anularis dispatch table.
 *
 * @note EMBED_TABLE_LAYOUT asserts the twenty members sit at consecutive EMBED_FUNCTION_POINTER_BYTES offsets, with
 * nothing else.
 * @note The twenty are mmgr_anular_init and three layers over the same bytes, and that call positions all
 *       three down. Seven members follow it for the byte ring, six for the segment view, and six for
 *       the loculi.
 */
typedef struct
{
    embed_bool (*init)(const AnularisCfg *args);          /**< Lays a fresh ring into the caller's storage. */
    size_t (*available)(const AnularisCfg *args);         /**< Bytes ready for a read. */
    size_t (*vacant)(const AnularisCfg *args);            /**< Bytes still free to write. */
    embed_bool (*read_byte)(const AnularisCfg *args);     /**< Takes one byte and advances the tail. */
    size_t (*read)(const AnularisCfg *args);              /**< Takes up to bytes and advances the tail once. */
    void (*peek)(const AnularisCfg *args);                /**< Copies bytes out and leaves the tail in place. */
    void (*consume)(const AnularisCfg *args);             /**< Advances the tail past bytes. */
    embed_bool (*put)(const AnularisCfg *args);           /**< Writes a whole span, or refuses it entire. */
    size_t (*seg_inflight)(const AnularisCfg *args);      /**< Segments filled and not yet released. */
    embed_bool (*seg_next)(const AnularisCfg *args);      /**< Index of the segment the producer fills next. */
    void (*seg_publish)(const AnularisCfg *args);         /**< Makes the filled segment visible to the consumer. */
    embed_bool (*seg_front)(const AnularisCfg *args);     /**< Index of the segment the consumer takes next. */
    void (*seg_release)(const AnularisCfg *args);         /**< Frees the front segment. */
    uint8_t *(*seg_at)(const AnularisCfg *args);          /**< The contiguous span of one segment. */
    embed_word (*loculus_ready)(const AnularisCfg *args); /**< Loculi that are free and not pinned. */
    embed_iword (*loculus_next)(const AnularisCfg *args); /**< Lowest set bit of a mask, or -1. */
    embed_bool (*loculus_hold)(const AnularisCfg *args);  /**< Takes a loculus and records its keepout. */
    const mmgr_ring_span *(*loculus_keepout)(const AnularisCfg *args); /**< The region a pinned loculus retains out. */
    void (*loculus_drop)(const AnularisCfg *args); /**< Gives a loculus back and leaves its bytes alone. */
    void (*loculus_mark)(const AnularisCfg *args); /**< Marks a loculus free. */
} MemoriaAnularisNs;
EMBED_TABLE_LAYOUT(MemoriaAnularisNs, init, available, vacant, read_byte, read, peek, consume, put, seg_inflight,
                   seg_next, seg_publish, seg_front, seg_release, seg_at, loculus_ready, loculus_next, loculus_hold,
                   loculus_keepout, loculus_drop, loculus_mark);

/**
 * @brief Lays a fresh ring into args->ring, over the bytes at args->buf.
 *
 * @param[in,out] args Storage, bytes, capacity and segment count [BORROWS].
 * @return             EMBED_TRUE when the ring is ready, EMBED_FALSE when it refused a size.
 * @note Refuses a capacity or a segment_count that is 0 or not a power of two, and a segment_count
 *       above capacity.
 * @note Given args->segment_bytes, the capacity may be any size that holds segment_count segments of it.
 *       The ring then has segments and loculi and no byte stream: the vacant bytes read 0, a put fails
 *       and a read takes nothing. The segments' counters wrap by segment_count, and a segment's place is
 *       its index times its size. So no size needs to be a power of two.
 * @note Marks every loculus free and none pinned, and clears the recorded keepouts.
 * @warning args->ring and args->buf are both the caller's, and the ring retains args->buf [BORROWS].
 * @warning Neither may be null, and nothing holds them there outside a MMGR_DEBUG_CHECKS build. A write
 *          goes through a null ring as soon as the sizes pass. A null buf goes in with no notice
 *          until the first move.
 * @warning args->buf must carry the alignment the caller's own accesses need. This call does not
 *          align it.
 */
EMBED_HOST_DEVICE embed_bool mmgr_anular_init(const AnularisCfg *args);

/**
 * @brief Returns the bytes ready for a read.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         Distance from the tail to the head, wrapped into the ring.
 * @warning The answer is only a snapshot. A concurrent producer may add more before the caller acts
 *          on it.
 */
EMBED_HOST_DEVICE size_t mmgr_anular_available(const AnularisCfg *args);

/**
 * @brief Returns the bytes still free to write.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         The capacity mmgr_anular_init received, less one, less the readable bytes.
 * @note One byte always stays back, which retains a full ring apart from an empty one.
 * @warning The answer is only a snapshot. A concurrent consumer may free more before the caller acts
 *          on it.
 */
EMBED_HOST_DEVICE size_t mmgr_anular_vacant(const AnularisCfg *args);

/**
 * @brief Takes one byte into args->dst and advances the tail past it.
 *
 * @param[in,out] args Ring and the destination byte [BORROWS].
 * @return             EMBED_TRUE when a byte came out, EMBED_FALSE when the ring was empty.
 * @note Writes through args->dst only when it returns EMBED_TRUE.
 * @note One byte per call, and so the cost is the call. A caller that draws a run of bytes
 *       wants mmgr_anular_read, which moves them a word at a time under one tail store.
 * @warning args->dst must be writable for one byte.
 */
EMBED_HOST_DEVICE embed_bool mmgr_anular_read_byte(const AnularisCfg *args);

/**
 * @brief Takes up to args->bytes into args->dst and advances the tail once at the end.
 *
 * @param[in,out] args Ring, destination and the max to take [BORROWS].
 * @return             Bytes actually taken, which is 0 when the ring was empty.
 * @note Moves the bytes in at max two runs, and so the wrap costs one extra move and not one per byte.
 * @note Reads the tail once and publishes it once and not per byte.
 * @warning args->dst must be writable for args->bytes.
 */
EMBED_HOST_DEVICE size_t mmgr_anular_read(const AnularisCfg *args);

/**
 * @brief Copies args->bytes from args->offset ahead of the tail into args->dst, and leaves the tail
 *        alone.
 *
 * @param[in,out] args Ring, destination, byte count and start offset [BORROWS].
 * @note Moves the bytes in at max two runs, the same way mmgr_anular_read does.
 * @warning Copies args->bytes whether or not that many arrived. Read mmgr_anular_available first.
 * @warning An args->bytes above the ring's capacity stops there. Two runs cover one lap at max.
 * @warning args->dst must be writable for args->bytes.
 */
EMBED_HOST_DEVICE void mmgr_anular_peek(const AnularisCfg *args);

/**
 * @brief Advances the tail past args->bytes.
 *
 * @param[in,out] args Ring and the byte count to drop [BORROWS].
 * @warning Advances whether or not that many arrived. Read mmgr_anular_available first.
 */
EMBED_HOST_DEVICE void mmgr_anular_consume(const AnularisCfg *args);

/**
 * @brief Writes args->bytes of args->src into the ring, or refuses the whole span.
 *
 * @param[in,out] args Ring, the bytes to write and their count [BORROWS].
 * @return             EMBED_TRUE when the span went in, EMBED_FALSE when it would not fit.
 * @note Checks the whole span against the vacant bytes first. A partial write never happens.
 * @note Advances a local head across the wrap and publishes it once, and so no half span is ever visible.
 * @warning args->src must be readable for args->bytes.
 */
EMBED_HOST_DEVICE embed_bool mmgr_anular_put(const AnularisCfg *args);

/**
 * @brief Returns the segments filled and not yet released.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         The distance between the claim and release counters.
 * @warning The reads of the two counters come one after the other, and so the answer is only a snapshot. A publish
 *          or a release may land between the reads, or after both.
 */
EMBED_HOST_DEVICE size_t mmgr_anular_seg_inflight(const AnularisCfg *args);

/**
 * @brief Reports the index of the segment the producer fills next.
 *
 * @param[in,out] args Ring, and where to write the index [BORROWS].
 * @return             EMBED_TRUE with the index in args->out_index, EMBED_FALSE when every segment is
 *                     in flight.
 * @note Writes through args->out_index only when it returns EMBED_TRUE.
 * @note The publish is separate. A half-filled segment is never visible to the consumer.
 * @note A EMBED_FALSE can go stale the moment the consumer releases a segment. A EMBED_TRUE cannot,
 *       since releases only make room.
 * @warning args->out_index must be writable.
 */
EMBED_HOST_DEVICE embed_bool mmgr_anular_seg_next(const AnularisCfg *args);

/**
 * @brief Makes the filled segment visible to the consumer.
 *
 * @param[in,out] args Ring to advance [BORROWS].
 * @note Only the producer calls this. The read and the write of the counter are two steps, which needs no
 *       atomicity between them only because one side owns it.
 * @warning Advances whether or not a segment filled. A publish with no mmgr_anular_seg_next to
 *          match puts more in flight than the ring holds, and that call then refuses
 *          until releases catch up.
 */
EMBED_HOST_DEVICE void mmgr_anular_seg_publish(const AnularisCfg *args);

/**
 * @brief Reports the index of the segment the consumer takes next.
 *
 * @param[in,out] args Ring, and where to write the index [BORROWS].
 * @return             EMBED_TRUE with the index in args->out_index, EMBED_FALSE when none is in flight.
 * @note Writes through args->out_index only when it returns EMBED_TRUE.
 * @note A EMBED_FALSE can go stale the moment the producer publishes a segment. A EMBED_TRUE cannot,
 *       since publishes only add.
 * @warning args->out_index must be writable.
 */
EMBED_HOST_DEVICE embed_bool mmgr_anular_seg_front(const AnularisCfg *args);

/**
 * @brief Frees the front segment.
 *
 * @param[in,out] args Ring to advance [BORROWS].
 * @note Segments release in the order of their claims.
 * @note Only the consumer calls this. The read and the write of the counter are two steps, which needs no
 *       atomicity between them only because one side owns it.
 * @warning Advances whether or not a segment was in flight. A release past the published count wraps
 *          the in-flight count and leaves mmgr_anular_seg_front with a segment on offer that never
 *          filled.
 */
EMBED_HOST_DEVICE void mmgr_anular_seg_release(const AnularisCfg *args);

/**
 * @brief Returns the contiguous span of segment args->index.
 *
 * @param[in] args Ring and the segment index [BORROWS].
 * @return         Its first byte inside the ring buffer [BORROWS].
 * @note The span runs for the segment size mmgr_anular_init received, or else for the capacity divided
 *       by the segment_count it received.
 * @warning Nothing checks args->index against the segment count, and no assertion covers it. An index
 *          at or past that count returns a pointer outside the ring's bytes.
 */
EMBED_HOST_DEVICE uint8_t *mmgr_anular_seg_at(const AnularisCfg *args);

/**
 * @brief Returns the loculi that are free and not pinned.
 *
 * @param[in] args Ring to inspect [BORROWS].
 * @return         The free mask with the pinned ones cleared, bounded to MMGR_RING_LOCULI.
 * @note A loculus is takeable only when it is free and not pinned, and that leaves reuse safe.
 * @warning The answer is only a snapshot. The reads of the two masks come one after the other, and a hold
 *          or a drop may land before the caller acts on it. mmgr_anular_loculus_hold settles that race,
 *          and refuses a loculus another caller took first.
 */
EMBED_HOST_DEVICE embed_word mmgr_anular_loculus_ready(const AnularisCfg *args);

/**
 * @brief Returns the index of the lowest set bit of args->mask.
 *
 * @param[in] args The mask to pick from [BORROWS].
 * @return         The index, or -1 when args->mask is empty.
 * @note Counts and not scans, and branches on nothing but the empty mask.
 * @note This reads only args->mask. This is the single one entry that never reaches the ring.
 * @warning The mask passes as given. A bit at or above MMGR_RING_LOCULI comes back as its index,
 *          and that index names no loculus, and so mmgr_anular_loculus_hold refuses it.
 */
EMBED_HOST_DEVICE embed_iword mmgr_anular_loculus_next(const AnularisCfg *args);

/**
 * @brief Takes loculus args->index and records the args->bytes at args->src that it retains out.
 *
 * @param[in,out] args Ring, the loculus, and the region to record [BORROWS].
 * @return             EMBED_TRUE when this caller took it, EMBED_FALSE when args->index names none or
 *                     another caller already holds it.
 * @note The recorded region stays valid until mmgr_anular_loculus_drop. A reader walks it in place.
 * @warning An out-of-range args->index names nothing, and so it reads as pinned and is never passed out.
 * @warning The ring retains args->src and mmgr_anular_loculus_keepout passes it back, and so it must
 *          outlive the hold [BORROWS].
 */
EMBED_HOST_DEVICE embed_bool mmgr_anular_loculus_hold(const AnularisCfg *args);

/**
 * @brief Returns the region loculus args->index retains out.
 *
 * @param[in] args Ring and the loculus [BORROWS].
 * @return         The recorded span, or NULL when args->index is out of range [BORROWS].
 * @note Passed back const. A reader walks it and leaves the ring's own record in place.
 * @warning The const covers the span and not the bytes it names. buf is reachable as a writable
 *          pointer, though the region reached mmgr_anular_loculus_hold as const.
 * @warning The record comes back for any loculus in range, pinned or not. A drop leaves it in place, and so
 *          afterwards it still names the last region that loculus recorded [BORROWS].
 */
EMBED_HOST_DEVICE const mmgr_ring_span *mmgr_anular_loculus_keepout(const AnularisCfg *args);

/**
 * @brief Gives loculus args->index back.
 *
 * @param[in,out] args Ring and the loculus [BORROWS].
 * @note Leaves the recorded span and the bytes alone. A restream can run again.
 * @note An out-of-range args->index names no bit and clears nothing, and a drop of a loculus with
 *       no pin does nothing.
 */
EMBED_HOST_DEVICE void mmgr_anular_loculus_drop(const AnularisCfg *args);

/**
 * @brief Marks loculus args->index free.
 *
 * @param[in,out] args Ring and the loculus [BORROWS].
 * @note Sets the free bit. The pinned bit is mmgr_anular_loculus_drop's to clear, and a loculus is
 *       takeable only when it is free and not pinned.
 * @note mmgr_anular_init sets the free bit for every loculus and no entry clears it, and so on a ring that
 *       call positioned down this changes nothing.
 * @note An out-of-range args->index names no bit and sets nothing.
 */
EMBED_HOST_DEVICE void mmgr_anular_loculus_mark(const AnularisCfg *args);

/**
 * @brief Dispatch table instance named anularis, whose members are the mmgr_anular_ entries.
 */
EMBED_TABLE_STORAGE MemoriaAnularisNs anularis EMBED_UNUSED = {
    .init = mmgr_anular_init,
    .available = mmgr_anular_available,
    .vacant = mmgr_anular_vacant,
    .read_byte = mmgr_anular_read_byte,
    .read = mmgr_anular_read,
    .peek = mmgr_anular_peek,
    .consume = mmgr_anular_consume,
    .put = mmgr_anular_put,
    .seg_inflight = mmgr_anular_seg_inflight,
    .seg_next = mmgr_anular_seg_next,
    .seg_publish = mmgr_anular_seg_publish,
    .seg_front = mmgr_anular_seg_front,
    .seg_release = mmgr_anular_seg_release,
    .seg_at = mmgr_anular_seg_at,
    .loculus_ready = mmgr_anular_loculus_ready,
    .loculus_next = mmgr_anular_loculus_next,
    .loculus_hold = mmgr_anular_loculus_hold,
    .loculus_keepout = mmgr_anular_loculus_keepout,
    .loculus_drop = mmgr_anular_loculus_drop,
    .loculus_mark = mmgr_anular_loculus_mark,
};

EMBED_END_DECLS

/** @} */

#endif
