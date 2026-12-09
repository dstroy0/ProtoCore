/* MMgr - ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file memoriam_praetereo.c
 * @brief DMA channel control, over a weak port layer an application replaces.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @warning The whole file exists only when MMGR_ENABLE_DMA holds.
 */
#include "memoriam_praetereo/memoriam_praetereo.h"

#if MMGR_ENABLE_DMA

/**
 * @brief Arguments for a channel open.
 *
 * @note Mirrors PraetCfg without its top-level const qualifiers. on_complete still points at a const
 *       PraetCallbackCfg.
 */
typedef struct
{
    uint8_t channel;                     /**< Channel to open. */
    uint8_t peripheral;                  /**< Peripheral the channel serves. */
    embed_bool loopback;                 /**< Open the channel looped back on itself. */
    const PraetCallbackCfg *on_complete; /**< Called when a transfer finishes [BORROWS]. */
} PraetOpenCtx;

/**
 * @brief Arguments for a transfer submit, and for a channel close.
 *
 * @note Mirrors PraetTransferCfg without its top-level const qualifiers. buf still points at const
 *       uint8_t.
 * @note praet_close reads channel alone.
 */
typedef struct
{
    uint8_t channel;    /**< Channel to act on. */
    const uint8_t *buf; /**< Bytes to send [BORROWS]. */
    uint16_t bytes;     /**< Bytes in buf. */
} PraetTransferCtx;

/**
 * @brief Weak default for a channel open, which refuses every request.
 *
 * @param[in] args Channel, peripheral and completion callback [BORROWS].
 * @return         EMBED_FALSE always.
 * @note EMBED_WEAK marks this weak where EMBED_HAS_ATTRIBUTE(weak) is non-zero, and EMBED_WEAK_DEFAULT
 *       names it the linker's alternate under MSVC. An application definition replaces it.
 * @note The (void)args discards the argument, since this body reads nothing.
 */
EMBED_WEAK_DEFAULT(mmgr_praet_hw_open)
EMBED_WEAK EMBED_HOST_DEVICE embed_bool EMBED_WEAK_NAME(mmgr_praet_hw_open)(const PraetCfg *args)
{
    (void)args;
    return EMBED_FALSE;
}

/**
 * @brief Weak default for a transfer submit, which refuses every request.
 *
 * @param[in] args Channel, buffer and byte count [BORROWS].
 * @return         EMBED_FALSE always.
 * @note EMBED_WEAK marks this weak where EMBED_HAS_ATTRIBUTE(weak) is non-zero, and EMBED_WEAK_DEFAULT
 *       names it the linker's alternate under MSVC. An application definition replaces it.
 * @note The (void)args discards the argument, since this body reads nothing.
 */
EMBED_WEAK_DEFAULT(mmgr_praet_hw_tx_submit)
EMBED_WEAK EMBED_HOST_DEVICE embed_bool EMBED_WEAK_NAME(mmgr_praet_hw_tx_submit)(const PraetTransferCfg *args)
{
    (void)args;
    return EMBED_FALSE;
}

/**
 * @brief Weak default for a channel close, which does nothing.
 *
 * @param[in] args Channel to close [BORROWS].
 * @note EMBED_WEAK marks this weak where EMBED_HAS_ATTRIBUTE(weak) is non-zero, and EMBED_WEAK_DEFAULT
 *       names it the linker's alternate under MSVC. An application definition replaces it.
 * @note The (void)args discards the argument, since this body reads nothing.
 */
EMBED_WEAK_DEFAULT(mmgr_praet_hw_close)
EMBED_WEAK EMBED_HOST_DEVICE void EMBED_WEAK_NAME(mmgr_praet_hw_close)(const PraetTransferCfg *args)
{
    (void)args;
}

/**
 * @brief Weak default for the poll hook, which does nothing.
 *
 * @param[in] args Channel to poll [BORROWS].
 * @note EMBED_WEAK marks this weak where EMBED_HAS_ATTRIBUTE(weak) is non-zero, and EMBED_WEAK_DEFAULT
 *       names it the linker's alternate under MSVC. An application definition replaces it.
 * @note The (void)args discards the argument, since this body reads nothing.
 */
EMBED_WEAK_DEFAULT(mmgr_praet_hw_poll)
EMBED_WEAK EMBED_HOST_DEVICE void EMBED_WEAK_NAME(mmgr_praet_hw_poll)(const PraetCfg *args)
{
    (void)args;
}

/**
 * @brief Checks the channel and the callback, then passes the request to the port layer.
 *
 * @param[in] args Channel, peripheral, loopback flag and completion callback [BORROWS].
 * @return         Whatever mmgr_praet_hw_open returns.
 * @warning args->channel must be below PRAET_CHANNELS, and args->on_complete must not be NULL.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool praet_open(const PraetOpenCtx *args)
{
    MMGR_ASSERT(args->channel < PRAET_CHANNELS, "no such channel");
    MMGR_ASSERT(args->on_complete != NULL, "an open channel reports completion");

    return EMBED_CALL(mmgr_praet_hw_open, PraetCfg, .channel = args->channel, .peripheral = args->peripheral,
                      .loopback = args->loopback, .on_complete = args->on_complete);
}

/**
 * @brief Checks the channel, then passes the transfer to the port layer.
 *
 * @param[in] args Channel, buffer and byte count [BORROWS].
 * @return         Whatever mmgr_praet_hw_tx_submit returns.
 * @note No byte bound assertion here. PraetSubmit bounds a span the schedule runs where it
 *       declares it, and a port bounds what it accepts.
 * @warning args->channel must be below PRAET_CHANNELS.
 */
EMBED_HOST_DEVICE EMBED_INLINE embed_bool praet_tx_submit(const PraetTransferCtx *args)
{
    MMGR_ASSERT(args->channel < PRAET_CHANNELS, "no such channel");

    return EMBED_CALL(mmgr_praet_hw_tx_submit, PraetTransferCfg, .channel = args->channel, .buf = args->buf,
                      .bytes = args->bytes);
}

/**
 * @brief Checks the channel, then asks the port layer to close it.
 *
 * @param[in] args Channel to close [BORROWS].
 * @note Passes only the channel on. buf and bytes take no part.
 * @warning args->channel must be below PRAET_CHANNELS.
 */
EMBED_HOST_DEVICE EMBED_INLINE void praet_close(const PraetTransferCtx *args)
{
    MMGR_ASSERT(args->channel < PRAET_CHANNELS, "no such channel");

    EMBED_CALL(mmgr_praet_hw_close, PraetTransferCfg, .channel = args->channel);
}

/**
 * @brief Binds this module's fixed arguments to EMBED_ENTRY, with the two types per entry.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] CtxType_    Context type this entry's backend takes.
 * @param[in] CfgType_    Argument type the caller passes.
 * @param[in] name_       Name after the mmgr_praet_ and praet_ prefixes, which the two share.
 * @param[in] ...         Initializers for the CtxType_ literal, written through the CfgType_ the
 *                        entry received.
 * @note Both types are parameters here. A channel open and a byte move on one take different
 *       arguments, and so the module carries two of each.
 */
#define PRAET_ENTRY(ReturnType_, CtxType_, CfgType_, name_, ...)                                                       \
    EMBED_ENTRY(mmgr_praet_, praet_, CtxType_, CfgType_, ReturnType_, name_, __VA_ARGS__)

/**
 * @brief Binds the same to EMBED_ENTRY_V, for an entry that returns nothing.
 *
 * @param[in] CtxType_ Context type this entry's backend takes.
 * @param[in] CfgType_ Argument type the caller passes.
 * @param[in] name_    Name after the mmgr_praet_ and praet_ prefixes.
 * @param[in] ...      Initializers for the CtxType_ literal, written through the CfgType_ the
 *                     entry received.
 */
#define PRAET_ENTRY_V(CtxType_, CfgType_, name_, ...)                                                                  \
    EMBED_ENTRY_V(mmgr_praet_, praet_, CtxType_, CfgType_, name_, __VA_ARGS__)

/**
 * @brief The public surface, one line per entry point.
 *
 * @note memoriam_praetereo.h describes each at its declaration.
 * @note mmgr_praet_close forwards args->channel alone. It reads no other member of its argument type.
 */
PRAET_ENTRY(embed_bool, PraetOpenCtx, PraetCfg, open, .channel = args->channel, .peripheral = args->peripheral,
            .loopback = args->loopback, .on_complete = args->on_complete)
PRAET_ENTRY(embed_bool, PraetTransferCtx, PraetTransferCfg, tx_submit, .channel = args->channel, .buf = args->buf,
            .bytes = args->bytes)
PRAET_ENTRY_V(PraetTransferCtx, PraetTransferCfg, close, .channel = args->channel)

/**
 * @brief Calls the port layer's poll hook.
 *
 * @param[in] args Channel to poll [BORROWS].
 * @note Hand-rolled, as mmgr_anular_init is, with no entry line. It passes args to the weak hook
 *       unchanged, with no check call in between. So there is no argument pack to build and no
 *       praet_ backend for EMBED_ENTRY to name.
 * @note Documented at the declaration in memoriam_praetereo.h.
 */
EMBED_HOST_DEVICE void mmgr_praet_poll(const PraetCfg *args)
{
    mmgr_praet_hw_poll(args);
}

#endif
