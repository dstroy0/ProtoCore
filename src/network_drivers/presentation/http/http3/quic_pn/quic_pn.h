// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_pn.h
 * @brief The packets of one QUIC packet number space: the ones that came, and the ones that wait for an ACK.
 *
 * An endpoint acknowledges the packets that it processed, and no other (RFC 9000 sec 13.1). ::QuicPnRx keeps the
 * largest number and the 63 numbers before it. The ACK frame then has the exact ranges.
 *
 * An endpoint sends the content of a lost packet again (RFC 9000 sec 13.3). ::QuicPnTx keeps, for each packet that
 * elicits an ACK, what the packet had. An ACK or a loss thus gives the streams and the control frames that it is about.
 * A full table stops new data. That bounds the packets in flight, as a congestion window does (RFC 9002 sec 7).
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_QUIC_PN_H
#define PROTOCORE_QUIC_PN_H

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h" // QuicAckFrame: the ranges of an ACK

EMBED_BEGIN_DECLS

/** @brief RFC 9002 sec 6.1.1: an ACK of a packet this much later shows that a packet got lost. */
#define PROTOCORE_QUIC_PN_REORDER 3u

/** @brief The packets that came in one number space. All zero is a space that got no packet. */
typedef struct
{
    uint64_t largest; ///< the largest number
    uint64_t seen;    ///< bit k: the packet @c largest - k came
} QuicPnRx;

/** @brief What a packet had, or a union over some packets. */
typedef struct
{
    uint32_t streams; ///< bit k: data or a control frame of the stream entry k
    uint32_t control; ///< the control frames of the connection, one bit each; the caller defines them
} QuicPnContent;

/** @brief One sent packet that waits for its ACK. */
typedef struct
{
    uint64_t pn;
    QuicPnContent has; ///< zero in the two members is a free entry
} QuicPnSent;

/** @brief The sent packets of one number space that wait for an ACK. All zero is an empty table. */
typedef struct
{
    QuicPnSent sent[PROTOCORE_QUIC_INFLIGHT];
} QuicPnTx;

/** @brief What one ACK frame did. */
typedef struct
{
    embed_bool progress; ///< it acknowledged a packet that waited
    QuicPnContent lost;  ///< what the packets had that it shows as lost
} QuicPnVerdict;

/**
 * @brief The entries of the module. No entry reads @c work.
 *
 * @var QuicPnNs::duplicate
 *                       whether a packet came before, or is too old to know
 * @var QuicPnNs::came
 *                       note a packet that the caller processed
 * @var QuicPnNs::room
 *                       whether the table can take one more sent packet
 * @var QuicPnNs::sent
 *                       note a sent packet and what it had
 * @var QuicPnNs::acked
 *                       take an ACK frame: remove what it acknowledges and what it shows as lost
 * @var QuicPnNs::lose
 *                       remove every packet as lost, after a probe timeout
 * @var QuicPnNs::waiting
 *                       the union of what the packets in the table have
 * @var QuicPnNs::forget
 *                       remove a content from every packet, because the caller sends it again from the start
 */
typedef struct
{
    embed_bool (*duplicate)(const uint8_t *, const QuicPnRx *, uint64_t);
    void (*came)(const uint8_t *, QuicPnRx *, uint64_t);
    embed_bool (*room)(const uint8_t *, const QuicPnTx *);
    void (*sent)(const uint8_t *, QuicPnTx *, uint64_t, QuicPnContent);
    QuicPnVerdict (*acked)(const uint8_t *, QuicPnTx *, const QuicAckFrame *);
    QuicPnContent (*lose)(const uint8_t *, QuicPnTx *);
    QuicPnContent (*waiting)(const uint8_t *, const QuicPnTx *);
    void (*forget)(const uint8_t *, QuicPnTx *, QuicPnContent);
} QuicPnNs;

/** @brief True when @p pn came before, or is more than 63 below the largest (RFC 9000 sec 12.3). */
embed_bool protocore_quic_pn_duplicate(const uint8_t *work, const QuicPnRx *rx, uint64_t pn);
/** @brief Note that the packet @p pn came and that the caller processed it. */
void protocore_quic_pn_came(const uint8_t *work, QuicPnRx *rx, uint64_t pn);
/** @brief True when the table has a free entry. */
embed_bool protocore_quic_pn_room(const uint8_t *work, const QuicPnTx *tx);
/** @brief Note the sent packet @p pn. The caller examined QuicPnNs::room before the build of the packet. */
void protocore_quic_pn_sent(const uint8_t *work, QuicPnTx *tx, uint64_t pn, QuicPnContent has);
/** @brief Take the ACK frame @p ack, which QuicFrameNs::parse examined. */
QuicPnVerdict protocore_quic_pn_acked(const uint8_t *work, QuicPnTx *tx, const QuicAckFrame *ack);
/** @brief Remove every packet, and give the union of what they had. */
QuicPnContent protocore_quic_pn_lose(const uint8_t *work, QuicPnTx *tx);
/** @brief The union of what the packets in the table have. */
QuicPnContent protocore_quic_pn_waiting(const uint8_t *work, const QuicPnTx *tx);
/** @brief Remove the bits of @p has from every packet. A packet with no bit left is free. */
void protocore_quic_pn_forget(const uint8_t *work, QuicPnTx *tx, QuicPnContent has);

/** @brief Module namespace. */
PROTOCORE_NS QuicPnNs QuicPn PROTOCORE_UNUSED = {.duplicate = protocore_quic_pn_duplicate,
                                                 .came = protocore_quic_pn_came,
                                                 .room = protocore_quic_pn_room,
                                                 .sent = protocore_quic_pn_sent,
                                                 .acked = protocore_quic_pn_acked,
                                                 .lose = protocore_quic_pn_lose,
                                                 .waiting = protocore_quic_pn_waiting,
                                                 .forget = protocore_quic_pn_forget};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_QUIC_PN_H
