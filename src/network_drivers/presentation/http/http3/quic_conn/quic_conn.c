// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file quic_conn.c
 * @brief Stateful QUIC v1 server connection engine (see quic_conn.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP3

#if PROTOCORE_ENABLE_HTTP3

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/http/http3/quic_conn/quic_conn.h"
#include "network_drivers/presentation/http/http3/quic_crypto/quic_crypto.h"
#include "network_drivers/presentation/http/http3/quic_frame/quic_frame.h"
#include "network_drivers/presentation/http/http3/quic_packet/quic_packet.h"
#include "network_drivers/presentation/http/http3/quic_tls/quic_tls.h"
#include "network_drivers/presentation/http/http3/quic_varint/quic_varint.h"
#include "server/core/worker/worker.h" // the context span is key material
#include "shared/octets/octets.h"
#include "src/crypto/aead/aead.h" // IDEMIP_AEAD_TAG_LEN

static embed_u8 quic_tls_work[16];    // the borrow an entry takes; QuicTlsServer never reads it
static embed_u8 quic_crypto_work[16]; // the borrow an entry takes; QuicCrypto never reads it

static embed_u8 quic_packet_work[16]; // the borrow an entry takes; QuicPacket never reads it

static embed_u8 quic_frame_work[16];  // the borrow an entry takes; QuicFrame never reads it
static embed_u8 quic_varint_work[16]; // the borrow an entry takes; QuicVarint never reads it

EMBED_BEGIN_DECLS

// The two low bits of a stream id give who opened it, and if both ends send on it (RFC 9000 sec 2.1).
enum
{
    STREAM_CLIENT_BIDI = 0,
    STREAM_SERVER_BIDI = 1,
    STREAM_CLIENT_UNI = 2,
    STREAM_SERVER_UNI = 3
};

// ---------------------------------------------------------------------------
// The packets of one number space: the ones that came, and the ones that wait for an ACK
// ---------------------------------------------------------------------------
//
// An endpoint acknowledges the packets that it processed, and no other (RFC 9000 sec 13.1). QuicPnRx keeps the largest
// number and the 63 numbers before it. The ACK frame then has the exact ranges.
//
// An endpoint sends the content of a lost packet again (RFC 9000 sec 13.3). QuicPnTx keeps, for each packet that
// elicits an ACK, what the packet had. An ACK or a loss thus gives the streams and the control frames that it is about.
// The congestion window of RFC 9002 sec 7 bounds the octets in flight, and the table has room for the largest window.

// The control frames of the connection that go out again after a loss, one bit each in QuicPnContent.
enum
{
    CTL_CRYPTO = 1u << 0,
    CTL_HANDSHAKE_DONE = 1u << 1,
    CTL_MAX_DATA = 1u << 2,
    CTL_MAX_STREAMS_BIDI = 1u << 3,
    CTL_MAX_STREAMS_UNI = 1u << 4,
    CTL_RETIRE_ID = 1u << 5 ///< the first of QUIC_RETIRES frames, one bit each
};

// The packet needs an ACK, and a loss of it has nothing to send again. An enumerator is an int, and it has no room for
// this bit.
#define CTL_BARE 0x80000000u

// RFC 9002 sec 6.1.1: an ACK of a packet this much later shows that a packet got lost.
#define PN_REORDER 3u

// The packets that came in one number space. All zero is a space that got no packet.
typedef struct
{
    embed_u64 largest; ///< the largest number
    embed_u64 seen;    ///< bit k: the packet @c largest - k came
} QuicPnRx;

// What a packet had, or a union over some packets.
typedef struct
{
    embed_u32 streams; ///< bit k: data or a control frame of the stream entry k
    embed_u32 control; ///< the control frames of the connection, one bit each; the caller defines them
} QuicPnContent;

// One sent packet that waits for its ACK.
typedef struct
{
    embed_u64 pn;
    QuicPnContent has; ///< zero in the two members is a free entry
    embed_u32 at_ms;   ///< when it went out
    embed_u32 size;    ///< its octets in the datagram
} QuicPnSent;

// The sent packets of one number space that wait for an ACK. All zero is an empty table.
typedef struct
{
    QuicPnSent sent[PROTOCORE_QUIC_INFLIGHT];
} QuicPnTx;

// The packets that one step took out of the table: the ones with an ACK, or the lost ones.
typedef struct
{
    QuicPnSent out[PROTOCORE_QUIC_INFLIGHT];
    embed_word count;
    QuicPnContent has; ///< the union of what they had
} QuicPnTaken;

// The numbers that QuicPnRx keeps: the largest one, and 63 before it.
#define RX_WINDOW 64u

// True when @p pn came before, or is more than 63 below the largest (RFC 9000 sec 12.3).
static embed_bool pn_duplicate(const QuicPnRx *rx, embed_u64 pn)
{
    if (rx->seen == 0u || pn > rx->largest)
    {
        return EMBED_FALSE;
    }
    const embed_u64 age = rx->largest - pn;
    return (embed_bool)(age >= RX_WINDOW || ((rx->seen >> age) & 1u) != 0u);
}

// Note that the packet @p pn came and that the engine processed it.
static void pn_came(QuicPnRx *rx, embed_u64 pn)
{
    if (rx->seen == 0u || pn > rx->largest)
    {
        const embed_u64 step = pn - rx->largest;
        // C does not define a shift by the width of the type. A step past the window leaves none of the old numbers.
        const embed_u64 kept = step < RX_WINDOW ? rx->seen << step : 0u;
        rx->seen = kept | 1u;
        rx->largest = pn;
        return;
    }
    const embed_u64 age = rx->largest - pn;
    if (age < RX_WINDOW)
    {
        rx->seen |= (embed_u64)1u << age;
    }
}

// True when the entry has a packet.
static embed_bool taken(const QuicPnSent *entry)
{
    return (embed_bool)((entry->has.streams | entry->has.control) != 0u);
}

static QuicPnContent join(QuicPnContent left, QuicPnContent right)
{
    return (QuicPnContent){.streams = left.streams | right.streams, .control = left.control | right.control};
}

// True when the table has a free entry.
static embed_bool pn_room(const QuicPnTx *tx)
{
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        if (!taken(&tx->sent[i]))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Note a sent packet. The build of a packet makes room for it first.
static void pn_sent(QuicPnTx *tx, const QuicPnSent *packet)
{
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        if (!taken(&tx->sent[i]))
        {
            tx->sent[i] = *packet;
            return;
        }
    }
}

// True when the ACK frame acknowledges @p pn. QuicFrame.parse examined the ranges: each varint is there, and no range
// goes below zero (RFC 9000 sec 19.3.1).
static embed_bool in_ranges(const QuicAckFrame *ack, embed_u64 pn)
{
    embed_u64 high = ack->largest;
    embed_u64 low = high - ack->first_range;
    const embed_u8 *at = ack->ranges;
    embed_word left = ack->ranges_len;
    if (pn > high)
    {
        return EMBED_FALSE;
    }
    while (pn < low && left > 0u)
    {
        embed_u64 gap = 0u;
        embed_u64 length = 0u;
        embed_word used = 0u;
        (void)QuicVarint.decode(quic_varint_work, at, left, &gap, &used);
        at += used;
        left -= used;
        (void)QuicVarint.decode(quic_varint_work, at, left, &length, &used);
        at += used;
        left -= used;
        high = low - gap - 2u;
        low = high - length;
    }
    return (embed_bool)(pn >= low && pn <= high);
}

// Move the entry @p i of the table to the packets that a step took.
static void pn_take(QuicPnTx *tx, embed_word i, QuicPnTaken *into)
{
    into->out[into->count] = tx->sent[i];
    into->has = join(into->has, tx->sent[i].has);
    into->count++;
    tx->sent[i] = (QuicPnSent){.pn = 0u};
}

// Take the packets that the ACK frame acknowledges.
static void pn_acked(QuicPnTx *tx, const QuicAckFrame *ack, QuicPnTaken *acked)
{
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        if (taken(&tx->sent[i]) && in_ranges(ack, tx->sent[i].pn))
        {
            pn_take(tx, i, acked);
        }
    }
}

// Take the lost packets (RFC 9002 sec 6.1). The packet @p largest has an ACK. A packet counts as lost where it went out
// three numbers before that one, or where it is @p wait_ms old. The result is the time until the next loss, or 0.
static embed_u32 pn_lost(QuicPnTx *tx, embed_u64 largest, embed_u32 now_ms, embed_u32 wait_ms, QuicPnTaken *lost)
{
    embed_u32 next = 0u;
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        const QuicPnSent *const entry = &tx->sent[i];
        if (!taken(entry) || entry->pn > largest)
        {
            continue;
        }
        const embed_u32 age = now_ms - entry->at_ms;
        if (largest - entry->pn >= PN_REORDER || age >= wait_ms)
        {
            pn_take(tx, i, lost);
        }
        else
        {
            next = next == 0u || wait_ms - age < next ? wait_ms - age : next;
        }
    }
    return next;
}

// The union of what the packets in the table have.
static QuicPnContent pn_waiting(const QuicPnTx *tx)
{
    QuicPnContent all = {.streams = 0u, .control = 0u};
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        all = join(all, tx->sent[i].has);
    }
    return all;
}

// The octets that wait for an ACK.
static embed_u32 pn_octets(const QuicPnTx *tx)
{
    embed_u32 all = 0u;
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        all += taken(&tx->sent[i]) ? tx->sent[i].size : 0u;
    }
    return all;
}

// The entry of the oldest packet, or PROTOCORE_QUIC_INFLIGHT where the table is empty. A packet with content that can
// go out again comes before one with none.
static embed_word pn_oldest(const QuicPnTx *tx)
{
    embed_word oldest = PROTOCORE_QUIC_INFLIGHT;
    embed_bool full = EMBED_FALSE;
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        const QuicPnSent *const entry = &tx->sent[i];
        const embed_bool has = (embed_bool)((entry->has.streams | (entry->has.control & ~CTL_BARE)) != 0u);
        if (taken(entry) &&
            (oldest == PROTOCORE_QUIC_INFLIGHT || (has && !full) || (has == full && entry->pn < tx->sent[oldest].pn)))
        {
            oldest = i;
            full = has;
        }
    }
    return oldest;
}

// The streams of the packets from the number @p from on.
static embed_u32 pn_streams_from(const QuicPnTx *tx, embed_u64 from)
{
    embed_u32 all = 0u;
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        all |= tx->sent[i].pn >= from ? tx->sent[i].has.streams : 0u;
    }
    return all;
}

// Remove the bits of @p has from every packet. A packet with no other bit stays in flight (RFC 9002 sec 2).
static void pn_forget(QuicPnTx *tx, QuicPnContent has)
{
    for (embed_word i = 0u; i < PROTOCORE_QUIC_INFLIGHT; i++)
    {
        QuicPnContent *const entry = &tx->sent[i].has;
        const embed_bool was = taken(&tx->sent[i]);
        entry->streams &= ~has.streams;
        entry->control &= ~has.control;
        entry->control |= was ? CTL_BARE : 0u; // it stays in the table
    }
}

// The connection IDs of the client that this server keeps: the value of its active_connection_id_limit parameter.
#define QUIC_PEER_IDS 2u
// Sec 5.1.2: a RETIRE_CONNECTION_ID frame waits for its ACK. An endpoint has room for two times the limit above.
#define QUIC_RETIRES (2u * QUIC_PEER_IDS)
// The paths of a connection: the one in use, the last good one, and a new one that the client tries.
#define QUIC_PATHS 3u
// The PATH_CHALLENGE frames of the client that wait for an answer.
#define QUIC_PATH_ANSWERS 4u
// The PATH_CHALLENGE frames of one path test. The test ends three Probe Timeouts after its start (sec 8.2.4).
#define QUIC_PATH_ASKS 2u

// RFC 9002 sec 6.2.2: the round trip time before the first measure.
#define QUIC_FIRST_RTT_MS 333u
// RFC 9002 sec 7.2: the congestion window at the start, and the smallest one.
#define QUIC_WINDOW_START (10u * PROTOCORE_QUIC_MAX_DATAGRAM < 14720u ? 10u * PROTOCORE_QUIC_MAX_DATAGRAM : 14720u)
#define QUIC_WINDOW_LEAST (2u * PROTOCORE_QUIC_MAX_DATAGRAM)
// The largest time that a measure can have. The sums of the Probe Timeout then stay below 2^32.
#define QUIC_RTT_MOST_MS 60000u
// The table of the packets bounds the window.
#define QUIC_WINDOW_MOST (PROTOCORE_QUIC_INFLIGHT * PROTOCORE_QUIC_MAX_DATAGRAM)
EMBED_STATIC_ASSERT(QUIC_WINDOW_MOST >= QUIC_WINDOW_LEAST, "PROTOCORE_QUIC_INFLIGHT must be 2 or more");

// What the engine knows of the path in use (RFC 9002 sec 5 and sec 7).
typedef struct
{
    embed_u32 rtt_8;       ///< smoothed_rtt, in eighths of a millisecond
    embed_u32 var_4;       ///< rttvar, in quarters of a millisecond
    embed_u32 rtt_least;   ///< min_rtt
    embed_u32 rtt_last;    ///< latest_rtt
    embed_u32 since_ms;    ///< the packets from this time on went to this path
    embed_u32 known_ms;    ///< the time of the first measure (valid when known)
    embed_u32 window;      ///< the octets that can be in flight
    embed_u32 threshold;   ///< the slow start ends at this window
    embed_u32 grown;       ///< the octets with an ACK that did not make the window larger yet
    embed_u32 recovery_ms; ///< the start of the recovery period (valid when recovers)
    embed_bool known;      ///< the path has a measure
    embed_bool recovers;   ///< a recovery period started on this path
} QuicRoute;

// One connection ID of the client.
typedef struct
{
    embed_u64 sequence;
    embed_u8 id[QUIC_MAX_CID_LEN];
    embed_u8 len; ///< 0: a free entry
} QuicPeerId;

// The data of a PATH_CHALLENGE frame that went out.
typedef struct
{
    embed_u8 data[PROTOCORE_QUIC_PATH_DATA_LEN];
    embed_bool whole; ///< its datagram had 1200 octets
} QuicPathAsk;

// One address of the client.
typedef struct
{
    QuicPeer peer;
    embed_u64 came; ///< the octets that came from it
    embed_u64 went; ///< the octets that went to it
    QuicPathAsk asked[QUIC_PATH_ASKS];
    embed_u32 due_ms; ///< when the test goes on (valid when armed)
    embed_u8 asks;    ///< the PATH_CHALLENGE frames that went out in this test
    embed_bool used;
    embed_bool
        proven;      ///< the client has this address. Thus the limit of three times the octets that came has no effect
    embed_bool test; ///< a test runs
    embed_bool ask;  ///< a PATH_CHALLENGE needs a send
    embed_bool armed;
    embed_bool late; ///< the first Probe Timeout of the test ended
} QuicPath;

// A PATH_CHALLENGE frame of the client that waits for its answer.
typedef struct
{
    embed_u8 data[PROTOCORE_QUIC_PATH_DATA_LEN];
    embed_u8 path; ///< the path that it came on. The answer goes there (sec 8.2.2)
} QuicPathAnswer;

// The octets that a packet needs for its headers, its tag and a useful part of the flight.
#define QUIC_PACKET_ROOM 128u

// The unidirectional streams of an HTTP/3 connection: a control stream and two QPACK streams for each end. RFC 9114
// sec 6.2 makes a server permit three. The other entries are for requests.
#define UNI_STREAMS 3u
EMBED_STATIC_ASSERT(
    PROTOCORE_QUIC_MAX_STREAMS > 2u * UNI_STREAMS,
    "PROTOCORE_QUIC_MAX_STREAMS must have an entry for each of the six control streams, and one for a request");
EMBED_STATIC_ASSERT(PROTOCORE_QUIC_MAX_STREAMS <= 32u, "QuicPnContent.streams has one bit for each stream entry");

// Per-connection stream state. The bytes that it sends are in the plaintext span at a fixed offset. Thus only the state
// that the code cannot derive is here.
typedef struct
{
    embed_u64 id;           ///< stream id (0xFFFFFFFFFFFFFFFFULL = free entry)
    embed_u64 rx_off;       ///< next in-order byte offset expected; the final size after rx_fin
    embed_u64 tx_limit;     ///< the bytes that the peer lets us send on this stream (MAX_STREAM_DATA)
    embed_u64 reset_error;  ///< the error code of our RESET_STREAM
    embed_u64 stop_error;   ///< the error code of our STOP_SENDING
    embed_u8 *tx;           ///< PROTOCORE_QUIC_STREAM_TX bytes of the connection's plaintext span
    embed_u64 tx_base;      ///< the stream offset of the first byte in tx; the peer has each byte before it
    embed_u64 tx_high;      ///< the offset after the last byte that went out; the peer counts these against its limits
    embed_word tx_have;     ///< bytes buffered to send
    embed_word tx_sent;     ///< bytes of tx on the wire in this pass; a loss starts the pass again
    embed_u64 tx_pass;      ///< the first packet number of this pass
    embed_bool rx_fin;      ///< the peer ended its side, with a FIN or a RESET_STREAM
    embed_bool tx_fin;      ///< a FIN goes out after the buffered tx bytes
    embed_bool tx_fin_sent; ///< the FIN went out in this pass
    embed_bool tx_reset;    ///< our side ends with a RESET_STREAM, and no data goes out after it
    embed_bool tx_reset_sent; ///< the RESET_STREAM went out
    embed_bool stop;          ///< we ask the peer to end its side
    embed_bool stop_sent;     ///< the STOP_SENDING went out
} QuicStream;

// The streams of one kind that the client opened. A stream number is the id without its two low bits.
typedef struct
{
    embed_u64 base;  ///< each stream below this number ended
    embed_u64 ended; ///< bit k: the stream base + k ended
    embed_u64 limit; ///< the client can open the streams below this number (MAX_STREAMS)
} QuicStreamWindow;

// One packet-number space (Initial / Handshake / Application).
typedef struct
{
    embed_u64 next_pn;           ///< next packet number to send in this space
    embed_i64 largest_acked;     ///< largest of our PNs the peer acknowledged (-1 = none)
    QuicPnRx rx;                 ///< the packets that came in this space
    QuicPnTx tx;                 ///< our packets that wait for an ACK
    embed_bool ack_eliciting_rx; ///< a packet that elicits an ACK has no ACK yet (we owe an ACK)
    embed_bool discarded;        ///< this space has no keys now
    embed_u64 crypto_rx_off;     ///< in-order CRYPTO bytes already delivered to the TLS handshake
    embed_u8 *crypto_rx;         ///< PROTOCORE_QUIC_CRYPTO_RX bytes of the connection's plaintext span
    embed_word crypto_rx_have;   ///< contiguous CRYPTO bytes buffered at crypto_rx_off
    embed_u64 crypto_tx_off;     ///< CRYPTO flight bytes already sent from this level
    embed_u32 sent_ms;           ///< when the last packet that needs an ACK went out
    embed_u32 last_ms;           ///< when the last packet of all went out
    embed_u32 loss_ms;           ///< when the next packet counts as lost (valid when loss_armed)
    embed_u32 acked_ms;          ///< when the latest packet with an ACK went out (valid when acked_any)
    embed_bool acked_any;
    embed_bool loss_armed;
    embed_bool probe; ///< a Probe Timeout ended, and a packet that needs an ACK must go out
} QuicPnSpace;

// The one definition, private to this TU. It sits at QUIC_OFF_CTX in the caller's secure span. Thus
// its size never leaves this file and no consumer can name it.
typedef struct
{
    embed_u8 *b; ///< the plaintext span of the connection, bound one time and kept for its life

    embed_u8 scid[QUIC_MAX_CID_LEN]; ///< our connection ID (peer's DCID toward us)
    embed_u8 scid_len;
    embed_u8 dcid[QUIC_MAX_CID_LEN]; ///< peer's connection ID (our DCID toward the peer)
    embed_u8 dcid_len;
    embed_u8 odcid[QUIC_MAX_CID_LEN]; ///< client's original DCID (Initial keys + transport param)
    embed_u8 odcid_len;

    QuicInitialSecrets initial; ///< Initial keys derived from odcid
    QuicTls tls;                ///< the TLS 1.3 handshake

    QuicPnSpace space[3]; ///< indexed by QUIC_ENC_*

    QuicStream streams[PROTOCORE_QUIC_MAX_STREAMS];

    QuicConnCallbacks cb;

    QuicStreamWindow bidi;   ///< the request streams of the client
    QuicStreamWindow uni;    ///< the control streams of the client
    embed_u64 ours_opened;   ///< this server opened its unidirectional streams below this number
    embed_u64 rx_total;      ///< bytes of stream data that came
    embed_u64 rx_limit;      ///< the bytes that the client can send in total (MAX_DATA)
    embed_u64 rx_window;     ///< the step of that limit
    embed_u64 rx_bidi_limit; ///< the bytes that the client can send on one request stream
    embed_u64 rx_uni_limit;  ///< the bytes that the client can send on one control stream
    embed_u64 tx_total;      ///< bytes of stream data that went out, each one counted one time
    embed_u64 tx_limit;      ///< the bytes that we can send in total
    embed_u32 control_due;   ///< the CTL_ frames that need a send

    QuicPeerId ids[QUIC_PEER_IDS];     ///< the connection IDs of the client that are good. One of them is dcid
    QuicPnRx ids_came;                 ///< the sequence numbers of the NEW_CONNECTION_ID frames that came
    embed_u64 ids_retired;             ///< the client took back each ID below this number
    embed_u8 id_now;                   ///< the entry of the ID in use
    embed_u64 id_retire[QUIC_RETIRES]; ///< the number in the frame of the bit CTL_RETIRE_ID + k

    QuicPath path[QUIC_PATHS];
    QuicPathAnswer answer[QUIC_PATH_ANSWERS];
    RandomOctets draw;
    embed_u64 path_next; ///< a packet from here on moves the connection to its path (sec 9.3)
    embed_u8 answers;    ///< the entries of answer in use
    embed_u8 path_now;   ///< the path that the packets go to
    embed_u8 path_good;  ///< the last path that passed its test
    embed_u8 path_in;    ///< the path of the packet that the engine reads now
    embed_u8 path_out;   ///< the path of the packet that the engine builds now

    embed_bool established; ///< the handshake completed, and the application knows it
    embed_bool closed;      ///< a CONNECTION_CLOSE went out or arrived
    embed_bool draining;    ///< peer closed; we only drain

    embed_u64 phase_tx_pn;       ///< the first packet that went out in this key phase
    embed_u64 phase_rx_pn;       ///< the lowest packet that came in this key phase, or QUIC_NO_PACKET
    embed_u64 open_failed;       ///< the packets that did not open (RFC 9001 sec 6.6)
    embed_u32 phase_deadline_ms; ///< when the keys of the last phase end (valid when phase_armed)
    embed_bool phase_old;        ///< the keys of the last phase are still here
    embed_bool phase_armed;      ///< the time of those keys runs

    QuicRoute route;
    embed_u8 pto_count; ///< the Probe Timeouts one behind the other. Each one doubles the next

    embed_bool close_queued;    ///< we owe the peer a CONNECTION_CLOSE (fatal error hit)
    embed_bool close_is_app;    ///< send the application variant (0x1d)
    embed_bool close_sent;      ///< the CONNECTION_CLOSE is on the wire
    embed_u64 close_error;      ///< error code to report
    embed_u64 close_frame_type; ///< frame type that triggered it (0 when not frame-specific)
    embed_u32 close_asks;       ///< the packets of the client that came after our close
    embed_u32 now_ms;           ///< the time of the last poll
    embed_u32 idle_ms;          ///< the start of the idle time
    embed_bool idle_again;      ///< a packet came, and the next poll starts the idle time again
    embed_bool idle_sent;       ///< a packet that needs an ACK went out after the last packet that came
} QuicConnCtx;

// The two spans of the caller, split. The context takes the whole secure span, and the plaintext span has groups by
// field. Thus the stride of each region is a power of two, and stream i gets to its bytes with a shift, and not a
// multiply.
#define QUIC_OFF_CTX 0u
#define QUIC_OFF_TX 0u
#define QUIC_OFF_CRYPTO (QUIC_OFF_TX + (embed_word)PROTOCORE_QUIC_MAX_STREAMS * PROTOCORE_QUIC_STREAM_TX)
EMBED_STATIC_ASSERT(EMBED_SIZEOF(QuicConnCtx) <= PROTOCORE_QUIC_CONN_CTX_BORROW,
                    "PROTOCORE_QUIC_CONN_CTX_BORROW is short of the connection context - raise it in "
                    "protocore_config.h");
EMBED_STATIC_ASSERT(QUIC_OFF_CRYPTO + 3u * (embed_word)PROTOCORE_QUIC_CRYPTO_RX <= PROTOCORE_QUIC_CONN_BORROW,
                    "PROTOCORE_QUIC_CONN_BORROW is short of one outbound buffer per stream and one CRYPTO window "
                    "per packet-number space - raise it in protocore_config.h");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(QUIC_OFF_CTX % EMBED_ALIGNOF(QuicConnCtx) == 0,
                    "QUIC_OFF_CTX is not a multiple of alignof(QuicConnCtx) - QUIC_CTX() would return a misaligned "
                    "pointer; pad the region ahead of it");

// The handle a caller sets a call's members on, and the connection the bound span holds.
// The regions, at their offsets in the caller's spans.
#define QUIC_CTX(w)                                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const QuicConnCtx *)(const void *)((w) + QUIC_OFF_CTX),                                     \
        default: (QuicConnCtx *)(void *)((w) + QUIC_OFF_CTX))
// QUIC_OFF_CTX is 0. Thus a callback gets back the span of its bind.
#define QUIC_SPAN(c)                                                                                                   \
    _Generic((c), const embed_u8 *: (const embed_u8 *)(const void *)(c), default: (embed_u8 *)(void *)(c))
#define QUIC_TX(b, i) ((b) + QUIC_OFF_TX + (embed_word)(i) * PROTOCORE_QUIC_STREAM_TX)
#define QUIC_CRYPTO(b, i) ((b) + QUIC_OFF_CRYPTO + (embed_word)(i) * PROTOCORE_QUIC_CRYPTO_RX)

// The payload of a single STREAM frame cannot be larger than one datagram. Thus it can never overflow the reassembly
// buffer of a stream, and the clamp in handle_stream carries a coverage exclusion. Both sizes are macros that a build
// can override (quic_conn.h). Thus pin the relation here. A jumbo PROTOCORE_QUIC_MAX_DATAGRAM, or a small
// PROTOCORE_QUIC_STREAM_RX, must not make the excluded path reachable with no error.
EMBED_STATIC_ASSERT(
    PROTOCORE_QUIC_MAX_DATAGRAM < PROTOCORE_QUIC_STREAM_RX,
    "PROTOCORE_QUIC_STREAM_RX must exceed PROTOCORE_QUIC_MAX_DATAGRAM: one STREAM frame's payload is bounded by the "
    "datagram, and handle_stream relies on that to deliver it without clamping");

// The frame payload that build_frames fills is one datagram. Every builder that it calls (ACK, CRYPTO header,
// HANDSHAKE_DONE, STREAM header) must fit with room to spare. Thus their failure guards carry coverage exclusions. RFC
// 9000 sec 14.1 already requires at least 1200 octets for Initial packets. Thus pin that floor, because a smaller
// datagram makes those guards reachable.
EMBED_STATIC_ASSERT(
    PROTOCORE_QUIC_MAX_DATAGRAM >= 1200,
    "PROTOCORE_QUIC_MAX_DATAGRAM must be at least the RFC 9000 sec 14.1 minimum of 1200 octets, which is also "
    "what lets build_frames assume every frame builder has room");

// The open (decrypt) keys for an encryption level: Initial keys come from the DCID, Handshake and
// 1-RTT keys from the TLS handshake. Returns EMBED_NULL if that level's keys are not available yet.
static QuicPacketKeys *open_keys(QuicConnCtx *qc, int level)
{
    if (level == QUIC_ENC_INITIAL)
    {
        return &qc->initial.client;
    }
    QuicTlsServerV.keys_args.qt = &qc->tls;
    QuicTlsServerV.keys_args.level = level;
    QuicTlsServerV.keys_args.is_server = /*is_server=*/EMBED_FALSE;
    QuicTlsServer.keys(quic_tls_work);
    return QuicTlsServerV.pkt_keys;
}
static QuicPacketKeys *seal_keys(QuicConnCtx *qc, int level)
{
    if (level == QUIC_ENC_INITIAL)
    {
        return &qc->initial.server;
    }
    QuicTlsServerV.keys_args.qt = &qc->tls;
    QuicTlsServerV.keys_args.level = level;
    QuicTlsServerV.keys_args.is_server = /*is_server=*/EMBED_TRUE;
    QuicTlsServer.keys(quic_tls_work);
    return QuicTlsServerV.pkt_keys;
}

#define QUIC_NO_PACKET 0xFFFFFFFFFFFFFFFFULL // Past each packet number, which has 62 bits.

// RFC 9001 sec 6.6: AES-GCM permits 2^23 packets under one key, and 2^52 packets that do not open on one connection.
// This end asks for new keys at one half of the first limit. It closes a little before the limit, thus the close has
// room.
#define QUIC_KEY_PACKETS_MAX 0x800000u
#define QUIC_KEY_PACKETS_UPDATE (QUIC_KEY_PACKETS_MAX / 2u)
#define QUIC_KEY_PACKETS_CLOSE (QUIC_KEY_PACKETS_MAX - 16u)
#define QUIC_OPEN_FAILED_MAX 0x10000000000000ULL

// Move the 1-RTT keys to the next phase. @p rx_pn is the packet that asked for it, or QUIC_NO_PACKET for an update of
// this end. The keys of the last phase stay for a time, because an older packet can come late (RFC 9001 sec 6.5).
static void phase_move(QuicConnCtx *qc, embed_u64 rx_pn)
{
    QuicTlsServerV.keys_args.qt = &qc->tls;
    QuicTlsServer.key_update(quic_tls_work);
    qc->phase_tx_pn = qc->space[QUIC_ENC_APP].next_pn;
    qc->phase_rx_pn = rx_pn;
    qc->phase_old = EMBED_TRUE;
    qc->phase_armed = EMBED_FALSE;
}

// The engine is one translation unit. Their definitions are below, in dependency order.
static void quic_conn_close_transport(QuicConnCtx *qc, embed_u64 error_code);
static void quic_conn_close_application(QuicConnCtx *qc, embed_u64 error_code);
static embed_word quic_conn_stream_put(QuicConnCtx *qc, embed_u64 stream_id, const embed_u8 *data, embed_word len,
                                       embed_bool fin);
static embed_bool quic_conn_done(const QuicConnCtx *qc);
static embed_bool quic_conn_gone(const QuicConnCtx *qc);
static void queue_close(QuicConnCtx *qc, embed_u64 error_code, embed_u64 frame_type, embed_bool app);

// The connection's plaintext bytes, split by offset over its streams and packet-number spaces.
static embed_bool quic_conn_slot_storage(QuicConnCtx *qc)
{
    if (qc->b == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        qc->streams[i].tx = QUIC_TX(qc->b, i);
    }
    for (embed_word i = 0; i < 3; i++)
    {
        qc->space[i].crypto_rx = QUIC_CRYPTO(qc->b, i);
    }
    return EMBED_TRUE;
}

// Find a stream entry by id, or allocate one. EMBED_NULL if the table is full.

static QuicStream *stream_get(QuicConnCtx *qc, embed_u64 id, embed_bool create)
{
    if (!quic_conn_slot_storage(qc))
    {
        return EMBED_NULL; // the connection has no bytes; it holds no streams either
    }
    QuicStream *free_slot = EMBED_NULL;
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (qc->streams[i].id == id && qc->streams[i].id != 0xFFFFFFFFFFFFFFFFULL)
        {
            return &qc->streams[i];
        }
        if (!free_slot && qc->streams[i].id == 0xFFFFFFFFFFFFFFFFULL)
        {
            free_slot = &qc->streams[i];
        }
    }
    if (!create || !free_slot)
    {
        return EMBED_NULL;
    }
    // The bytes belong to the connection, and last longer than the stream that last used them.
    embed_u8 *tx = free_slot->tx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = free_slot, .val = 0, .bytes = EMBED_SIZEOF(*free_slot));
    free_slot->tx = tx;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tx, .val = 0, .bytes = PROTOCORE_QUIC_STREAM_TX);
    free_slot->id = id;
    // Sec 18.2: the client gives the limits. "Local" is a stream that the client opened.
    free_slot->tx_limit =
        (id & 3u) == STREAM_CLIENT_BIDI ? qc->tls.peer.initial_max_sd_bidi_local : qc->tls.peer.initial_max_sd_uni;
    return free_slot;
}

// Queue a transport close for an error in a 1-RTT frame.
static void refuse_frame(QuicConnCtx *qc, embed_u64 error_code, embed_u64 frame_type)
{
    queue_close(qc, error_code, frame_type, EMBED_FALSE);
}

// True when the stream @p number of the window ended.
static embed_bool window_ended(const QuicStreamWindow *w, embed_u64 number)
{
    return (embed_bool)(number < w->base || (number - w->base < 64u && ((w->ended >> (number - w->base)) & 1u) != 0u));
}

// Note the end of the stream @p number, which is in the window.
static void window_end(QuicStreamWindow *w, embed_u64 number)
{
    w->ended |= (embed_u64)1u << (number - w->base);
    while ((w->ended & 1u) != 0u)
    {
        w->ended >>= 1;
        w->base++;
    }
}

// Raise a stream limit to @p limit, and tell the client. Sec 4.6: a limit does not go down.
static void window_raise(QuicConnCtx *qc, QuicStreamWindow *w, embed_u64 limit, embed_u32 frame)
{
    if (limit > w->limit)
    {
        w->limit = limit;
        qc->control_due |= frame;
    }
}

// Let the client open as many streams as the table has entries for. The entries of its control streams stay for them.
static void grant_streams(QuicConnCtx *qc)
{
    embed_word ours = 0u;
    for (embed_word i = 0u; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (qc->streams[i].id != 0xFFFFFFFFFFFFFFFFULL && (qc->streams[i].id & 3u) == STREAM_SERVER_UNI)
        {
            ours++;
        }
    }
    const embed_word kept = UNI_STREAMS + ours;
    const embed_word room = kept < PROTOCORE_QUIC_MAX_STREAMS ? PROTOCORE_QUIC_MAX_STREAMS - kept : 0u;
    window_raise(qc, &qc->bidi, qc->bidi.base + room, CTL_MAX_STREAMS_BIDI);
    window_raise(qc, &qc->uni, qc->uni.base + UNI_STREAMS, CTL_MAX_STREAMS_UNI);
}

// Free the entry of a stream when both sides of it ended, and the client has all that we sent (sec 3.1, 3.2). Our own
// streams have no end. Their entry is free when the client has the data, because this server sends no more on them.
static void settle_stream(QuicConnCtx *qc, embed_word i)
{
    QuicStream *const st = &qc->streams[i];
    const embed_u64 id = st->id;
    if (id == 0xFFFFFFFFFFFFFFFFULL || (pn_waiting(&qc->space[QUIC_ENC_APP].tx).streams & (1u << i)) != 0u)
    {
        return;
    }
    const embed_u64 kind = id & 3u;
    if (kind == STREAM_SERVER_UNI)
    {
        if (st->tx_have > 0u && st->tx_sent == st->tx_have)
        {
            st->id = 0xFFFFFFFFFFFFFFFFULL;
            grant_streams(qc);
        }
        return;
    }
    const embed_bool ours_ended = st->tx_reset ? st->tx_reset_sent : st->tx_fin_sent;
    if (!st->rx_fin || (kind != STREAM_CLIENT_UNI && !ours_ended))
    {
        return;
    }
    st->id = 0xFFFFFFFFFFFFFFFFULL;
    window_end(kind == STREAM_CLIENT_UNI ? &qc->uni : &qc->bidi, id >> 2);
    grant_streams(qc);
    if (qc->cb.on_stream_closed)
    {
        qc->cb.on_stream_closed(qc->cb.app, QUIC_SPAN(qc), id);
    }
}

// The entry of the stream that a frame of the client names, or EMBED_NULL. @p client_sends is true for a frame about
// data of the client. Sec 19.4 to 19.10: a stream that cannot take the frame, and one past the limit, close the
// connection.
static QuicStream *named_stream(QuicConnCtx *qc, embed_u64 id, embed_u64 frame_type, embed_bool client_sends)
{
    const embed_u64 kind = id & 3u;
    if (kind == STREAM_SERVER_BIDI || kind == (client_sends ? STREAM_SERVER_UNI : STREAM_CLIENT_UNI))
    {
        refuse_frame(qc, PROTOCORE_QUIC_ERR_STREAM_STATE, frame_type);
        return EMBED_NULL;
    }
    if (kind == STREAM_SERVER_UNI)
    {
        if ((id >> 2) >= qc->ours_opened)
        {
            refuse_frame(qc, PROTOCORE_QUIC_ERR_STREAM_STATE, frame_type); // sec 19.5 and 19.10: no such stream yet
        }
        return stream_get(qc, id, EMBED_FALSE);
    }
    const QuicStreamWindow *const w = kind == STREAM_CLIENT_UNI ? &qc->uni : &qc->bidi;
    const embed_u64 number = id >> 2;
    if (number >= w->limit)
    {
        refuse_frame(qc, QUIC_ERR_STREAM_LIMIT, frame_type);
        return EMBED_NULL;
    }
    // A late copy of a frame can name a stream that ended. It must not open the stream again.
    return window_ended(w, number) ? EMBED_NULL : stream_get(qc, id, EMBED_TRUE);
}

// Send content again (sec 13.3). A stream goes out from the first byte in its buffer, and the peer drops what it has.
static void repeat(QuicConnCtx *qc, int level, QuicPnContent lost)
{
    if ((lost.control & CTL_CRYPTO) != 0u)
    {
        qc->space[level].crypto_tx_off = 0u;
    }
    // Explicit casts give the masks the width of the member
    qc->control_due |= lost.control & ~((embed_u32)CTL_CRYPTO | (embed_u32)CTL_BARE);
    for (embed_word i = 0u; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if ((lost.streams & (1u << i)) != 0u)
        {
            QuicStream *const st = &qc->streams[i];
            st->tx_sent = 0u;
            st->tx_pass = qc->space[level].next_pn;
            st->tx_fin_sent = EMBED_FALSE;
            st->tx_reset_sent = EMBED_FALSE;
            st->stop_sent = EMBED_FALSE;
        }
    }
}

// Send the content of a lost packet again. The packets that are still in flight then have no use for that content.
static void send_again(QuicConnCtx *qc, int level, QuicPnContent lost)
{
    repeat(qc, level, lost);
    pn_forget(&qc->space[level].tx, lost);
}

// Count bytes of the client against its limit, and raise the limit when less than half of the step remains (sec 4.2).
// False when they go past the limit, and the connection then closes.
static embed_bool count_received(QuicConnCtx *qc, embed_u64 bytes, embed_u64 frame_type)
{
    if (bytes > qc->rx_limit - qc->rx_total)
    {
        refuse_frame(qc, QUIC_ERR_FLOW_CONTROL, frame_type);
        return EMBED_FALSE;
    }
    qc->rx_total += bytes;
    if (qc->rx_limit - qc->rx_total < qc->rx_window / 2u)
    {
        qc->rx_limit = qc->rx_total + qc->rx_window;
        qc->control_due |= CTL_MAX_DATA;
    }
    return EMBED_TRUE;
}

// Start the measures of a path (RFC 9002 sec 5.3 and sec 7.2).
static void route_begin(QuicConnCtx *qc)
{
    qc->route = (QuicRoute){.rtt_8 = 8u * QUIC_FIRST_RTT_MS,
                            .var_4 = 2u * QUIC_FIRST_RTT_MS,
                            .since_ms = qc->now_ms,
                            .window = QUIC_WINDOW_START,
                            .threshold = 0xFFFFFFFFu};
}

static void quic_conn_open(const embed_u8 *work, QuicConnCtx *qc, const QuicTlsConfig *cfg, const embed_u8 *odcid,
                           embed_u8 odcid_len, const embed_u8 *peer_scid, embed_u8 peer_scid_len,
                           const embed_u8 *our_scid, embed_u8 our_scid_len, const QuicConnCallbacks *cb)
{
    embed_u8 *b = qc->b; // the plaintext span is the connection's, bound before this call
    EMBED_CALL(memor.set, MemoriaCfg, .dst = qc, .val = 0, .bytes = EMBED_SIZEOF(*qc));
    qc->b = b;
    (void)quic_conn_slot_storage(qc); // the entry refused a connection with no bytes
    // The span carries the previous connection's stream and handshake bytes.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = qc->b, .val = 0, .bytes = PROTOCORE_QUIC_CONN_BORROW);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->odcid, .src = odcid, .bytes = odcid_len);
    qc->odcid_len = odcid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->dcid, .src = peer_scid, .bytes = peer_scid_len);
    qc->dcid_len = peer_scid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->scid, .src = our_scid, .bytes = our_scid_len);
    qc->scid_len = our_scid_len;
    qc->cb = *cb;
    if (peer_scid_len != 0u)
    {
        // Sec 5.1.1: the ID of the handshake has the sequence number 0.
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->ids[0].id, .src = peer_scid, .bytes = peer_scid_len);
        qc->ids[0].len = peer_scid_len;
        pn_came(&qc->ids_came, 0u);
    }
    qc->path[0].used = EMBED_TRUE;
    qc->idle_again = EMBED_TRUE;
    qc->path[0].peer = *QuicConnV.init_args.peer;
    qc->now_ms = QuicConnV.timeout_args.now_ms;
    route_begin(qc);
    qc->draw = QuicConnV.init_args.draw;

    qc->phase_rx_pn = QUIC_NO_PACKET;
    QuicCrypto.derive_initial_secrets(work, qc->tls.keys_work, odcid, odcid_len, &qc->initial);

    for (int i = 0; i < 3; i++)
    {
        qc->space[i].largest_acked = -1;
    }
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        qc->streams[i].id = 0xFFFFFFFFFFFFFFFFULL;
    }

    // The server's transport parameters carry the connection IDs the handshake must echo.
    QuicTlsConfig c = *cfg;
    c.params.has_original_dcid = EMBED_TRUE;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c.params.original_dcid, .src = odcid, .bytes = odcid_len);
    c.params.original_dcid_len = odcid_len;
    c.params.has_initial_scid = EMBED_TRUE;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c.params.initial_scid, .src = our_scid, .bytes = our_scid_len);
    c.params.initial_scid_len = our_scid_len;
    c.peer_scid = qc->dcid;
    c.peer_scid_len = qc->dcid_len;
    // The stream limits come from the table of this file, and not from the caller.
    c.params.initial_max_streams_bidi = PROTOCORE_QUIC_MAX_STREAMS - 2u * UNI_STREAMS;
    c.params.initial_max_streams_uni = UNI_STREAMS;
    qc->bidi.limit = c.params.initial_max_streams_bidi;
    qc->uni.limit = c.params.initial_max_streams_uni;
    qc->rx_window = c.params.initial_max_data;
    qc->rx_limit = c.params.initial_max_data;
    qc->rx_bidi_limit = c.params.initial_max_sd_bidi_remote;
    qc->rx_uni_limit = c.params.initial_max_sd_uni;
    QuicTlsServerV.server_init_args.qt = &qc->tls;
    QuicTlsServerV.server_init_args.cfg = &c;
    QuicTlsServer.server_init(work);
}

// --- Frame handling --------------------------------------------------------------------------

// Queue a CONNECTION_CLOSE for a fatal error. The first error wins. It goes out at each level that the client can read
// (RFC 9000 sec 10.2.3).
static void queue_close(QuicConnCtx *qc, embed_u64 error_code, embed_u64 frame_type, embed_bool app)
{
    if (qc->close_queued || qc->closed)
    {
        return;
    }
    qc->close_queued = EMBED_TRUE;
    qc->close_is_app = app;
    qc->close_error = error_code;
    qc->close_frame_type = frame_type;
}

// True when TLS takes no more messages at @p level: its last message came.
static embed_bool crypto_ended(const QuicConnCtx *qc, int level)
{
    return (embed_bool)((level == QUIC_ENC_INITIAL && qc->tls.state != QTLS_START) ||
                        (level == QUIC_ENC_HANDSHAKE && qc->tls.state == QTLS_DONE));
}

// Take a CRYPTO frame. False when bytes before it did not come yet.
static embed_bool handle_crypto(QuicConnCtx *qc, int level, const QuicFrameHeader *f)
{
    QuicPnSpace *s = &qc->space[level];
    embed_u64 want = s->crypto_rx_off;
    if (f->crypto.offset > want)
    {
        return EMBED_FALSE;
    }
    if (f->crypto.offset + f->crypto.length <= want)
    {
        return EMBED_TRUE; // the bytes came before
    }
    if (crypto_ended(qc, level))
    {
        queue_close(qc, QUIC_ERR_PROTOCOL_VIOLATION, QUIC_FT_CRYPTO, EMBED_FALSE); // RFC 9001 sec 4.1.3
        return EMBED_TRUE;
    }
    embed_word skip = (embed_word)(want - f->crypto.offset);
    const embed_u8 *nd = f->crypto.data + skip;
    embed_word nl = (embed_word)(f->crypto.length - skip);
    if (nl > PROTOCORE_QUIC_CRYPTO_RX - s->crypto_rx_have)
    {
        queue_close(qc, PROTOCORE_QUIC_ERR_CRYPTO_FULL, QUIC_FT_CRYPTO, EMBED_FALSE); // sec 7.5
        return EMBED_TRUE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->crypto_rx + s->crypto_rx_have, .src = nd, .bytes = nl);
    s->crypto_rx_have += nl;
    s->crypto_rx_off += nl;

    QuicTlsServerV.recv_crypto_args.qt = &qc->tls;
    QuicTlsServerV.recv_crypto_args.level = level;
    QuicTlsServerV.recv_crypto_args.data = s->crypto_rx;
    QuicTlsServerV.recv_crypto_args.len = s->crypto_rx_have;
    QuicTlsServer.recv_crypto(quic_tls_work);
    embed_word used = QuicTlsServerV.n;
    if (used)
    {
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = s->crypto_rx, .src = s->crypto_rx + used,
                   .bytes = s->crypto_rx_have - used);
        s->crypto_rx_have -= used;
    }
    // A fatal TLS error (bad Finished, unsupported handshake) becomes a QUIC CRYPTO_ERROR. Report it to the client with
    // the TLS alert in the low byte (RFC 9001 sec 4.8), and do not stall. Transport parameters that are not valid have
    // their own error (RFC 9000 sec 7.4).
    if (qc->tls.state == QTLS_FAILED)
    {
        const embed_u64 error =
            qc->tls.transport_error != 0u ? qc->tls.transport_error : (embed_u64)QUIC_ERR_CRYPTO_BASE + qc->tls.alert;
        queue_close(qc, error, QUIC_FT_CRYPTO, EMBED_FALSE);
        return EMBED_TRUE;
    }
    if (crypto_ended(qc, level) && s->crypto_rx_have != 0u)
    {
        queue_close(qc, QUIC_ERR_PROTOCOL_VIOLATION, QUIC_FT_CRYPTO, EMBED_FALSE); // RFC 9001 sec 4.1.3
        return EMBED_TRUE;
    }
    // The end of the handshake opens 1-RTT, and lets us send HANDSHAKE_DONE. We keep the Handshake space live. Thus the
    // same outbound datagram still ACKs the Finished of the client. HANDSHAKE_DONE (at 1-RTT) tells the client that the
    // handshake has its confirmation (RFC 9001 sec 4.1.2).
    if (qc->tls.state == QTLS_DONE && !qc->established)
    {
        qc->established = EMBED_TRUE;
        qc->control_due |= CTL_HANDSHAKE_DONE;
        qc->path[qc->path_now].proven = EMBED_TRUE;
        qc->tx_limit = qc->tls.peer.initial_max_data;
        if (qc->cb.on_handshake_done)
        {
            qc->cb.on_handshake_done(qc->cb.app, QUIC_SPAN(qc));
        }
    }
    return EMBED_TRUE;
}

// The bytes that the client can send on the stream @p st.
static embed_u64 stream_limit(const QuicConnCtx *qc, const QuicStream *st)
{
    return (st->id & 3u) == STREAM_CLIENT_UNI ? qc->rx_uni_limit : qc->rx_bidi_limit;
}

// Take a STREAM frame. False when bytes before it did not come yet.
static embed_bool handle_stream(QuicConnCtx *qc, const QuicFrameHeader *f)
{
    QuicStream *const st = named_stream(qc, f->stream.id, f->type, EMBED_TRUE);
    if (!st)
    {
        return EMBED_TRUE;
    }
    // A varint has 62 bits. Thus the sum does not wrap.
    const embed_u64 end = f->stream.offset + f->stream.length;
    const embed_bool fin = (embed_bool)(f->stream.fin != 0u);
    // Sec 4.5: the final size does not change, and no data is past it.
    if ((st->rx_fin && (end > st->rx_off || (fin && end != st->rx_off))) || (fin && end < st->rx_off))
    {
        refuse_frame(qc, PROTOCORE_QUIC_ERR_FINAL_SIZE, f->type);
        return EMBED_TRUE;
    }
    if (end > stream_limit(qc, st))
    {
        refuse_frame(qc, QUIC_ERR_FLOW_CONTROL, f->type);
        return EMBED_TRUE;
    }
    if (f->stream.offset > st->rx_off)
    {
        return EMBED_FALSE;
    }
    const embed_word fresh =
        (embed_word)(end - (end < st->rx_off ? end : st->rx_off)); // Explicit cast: one datagram at most
    if (st->rx_fin || (fresh == 0u && !fin))
    {
        return EMBED_TRUE; // the bytes came before
    }
    if (!count_received(qc, fresh, f->type))
    {
        return EMBED_TRUE;
    }
    const embed_u8 *const data = fresh > 0u ? f->stream.data + (st->rx_off - f->stream.offset) : EMBED_NULL;
    st->rx_off += fresh;
    st->rx_fin = fin;
    if (qc->cb.on_stream_data)
    {
        qc->cb.on_stream_data(qc->cb.app, QUIC_SPAN(qc), st->id, data, fresh, fin);
    }
    settle_stream(qc, (embed_word)(st - qc->streams));
    return EMBED_TRUE;
}

// End our side of the stream with a RESET_STREAM. The data in flight does not go out again.
static void reset_stream(QuicConnCtx *qc, QuicStream *st, embed_u64 error_code)
{
    if (st->tx_reset)
    {
        return;
    }
    st->tx_reset = EMBED_TRUE;
    st->reset_error = error_code;
    const QuicPnContent has = {.streams = 1u << (st - qc->streams)};
    pn_forget(&qc->space[QUIC_ENC_APP].tx, has);
}

// The client ends its side of a stream with no more data. A request with no answer until now gets none (RFC 9114 sec
// 4.1.1), and our side ends with the error code of the client.
static void handle_reset(QuicConnCtx *qc, const QuicStreamCtlFrame *f)
{
    QuicStream *const st = named_stream(qc, f->id, QUIC_FT_RESET_STREAM, EMBED_TRUE);
    if (!st)
    {
        return;
    }
    if (f->size < st->rx_off || (st->rx_fin && f->size != st->rx_off))
    {
        refuse_frame(qc, PROTOCORE_QUIC_ERR_FINAL_SIZE, QUIC_FT_RESET_STREAM);
        return;
    }
    if (f->size > stream_limit(qc, st))
    {
        refuse_frame(qc, QUIC_ERR_FLOW_CONTROL, QUIC_FT_RESET_STREAM); // sec 4.5: the final size is data of the stream
        return;
    }
    if (st->rx_fin || !count_received(qc, f->size - st->rx_off, QUIC_FT_RESET_STREAM))
    {
        return;
    }
    st->rx_off = f->size;
    st->rx_fin = EMBED_TRUE;
    if ((st->id & 3u) == STREAM_CLIENT_BIDI && st->tx_base + st->tx_have == 0u && !st->tx_fin)
    {
        reset_stream(qc, st, f->value);
    }
    settle_stream(qc, (embed_word)(st - qc->streams));
}

// STOP_SENDING and MAX_STREAM_DATA: the client speaks about data of ours.
static void handle_stream_ctl(QuicConnCtx *qc, embed_u64 type, const QuicStreamCtlFrame *f)
{
    QuicStream *const st = named_stream(qc, f->id, type, EMBED_FALSE);
    // RFC 9114 sec 6.2.1: a control stream of ours stays open for the life of the connection, also after the client has
    // all of its data. A client that ends one gets the error of the application.
    if (type == QUIC_FT_STOP_SENDING && (f->id & 3u) == STREAM_SERVER_UNI)
    {
        if (!qc->close_queued && qc->cb.on_stream_closed)
        {
            qc->cb.on_stream_closed(qc->cb.app, QUIC_SPAN(qc), f->id);
        }
        return;
    }
    if (!st)
    {
        return;
    }
    if (type == QUIC_FT_MAX_STREAM_DATA)
    {
        st->tx_limit = f->value > st->tx_limit ? f->value : st->tx_limit;
        return;
    }
    reset_stream(qc, st, f->value); // sec 3.5
}

// The Probe Timeout of the 1-RTT packets with no backoff, in milliseconds (RFC 9002 sec 6.2.1).
static embed_u32 pto_base(const QuicConnCtx *qc)
{
    // Explicit cast: the parameter is below 2^14
    const embed_u32 ack_delay = qc->tls.have_peer ? (embed_u32)qc->tls.peer.max_ack_delay : 0u;
    const embed_u32 spread = qc->route.var_4 > 0u ? qc->route.var_4 : 1u;
    return (qc->route.rtt_8 >> 3) + spread + ack_delay;
}

// The Probe Timeout of a number space, with the backoff. The Initial and the Handshake packets get their ACK at once,
// and thus have no delay in it.
static embed_u32 pto_period(const QuicConnCtx *qc, int level)
{
    const embed_u32 spread = qc->route.var_4 > 0u ? qc->route.var_4 : 1u;
    const embed_u32 base = level == QUIC_ENC_APP ? pto_base(qc) : (qc->route.rtt_8 >> 3) + spread;
    return base << qc->pto_count; // the count stops at 8, and a measure is below 2^20
}

// Take a measure of the round trip time (RFC 9002 sec 5.3). The first one replaces the value of the start.
static void route_measure(QuicConnCtx *qc, embed_u32 latest, embed_u32 ack_delay)
{
    QuicRoute *const route = &qc->route;
    latest = latest < QUIC_RTT_MOST_MS ? latest : QUIC_RTT_MOST_MS;
    route->rtt_last = latest;
    if (!route->known)
    {
        route->known = EMBED_TRUE;
        route->known_ms = qc->now_ms;
        route->rtt_least = latest;
        route->rtt_8 = 8u * latest;
        route->var_4 = 2u * latest;
        return;
    }
    route->rtt_least = latest < route->rtt_least ? latest : route->rtt_least;
    const embed_u32 delay = qc->established && ack_delay > qc->tls.peer.max_ack_delay
                                ? (embed_u32)qc->tls.peer.max_ack_delay // explicit cast: the parameter is below 2^14
                                : ack_delay;
    const embed_u32 adjusted = latest >= route->rtt_least + delay ? latest - delay : latest;
    route->rtt_8 = route->rtt_8 - (route->rtt_8 >> 3) + adjusted;
    const embed_u32 smooth = route->rtt_8 >> 3;
    route->var_4 = route->var_4 - (route->var_4 >> 2) + (smooth > adjusted ? smooth - adjusted : adjusted - smooth);
}

// The octets in flight in all number spaces.
static embed_u32 in_flight(const QuicConnCtx *qc)
{
    embed_u32 all = 0u;
    for (int level = QUIC_ENC_INITIAL; level <= QUIC_ENC_APP; level++)
    {
        all += pn_octets(&qc->space[level].tx);
    }
    return all;
}

// Make the window larger for one packet with an ACK (RFC 9002 sec 7.3.1 and sec 7.3.3). A packet from before the
// recovery period, or from another path, does not count. Sec 7.8: a window with room to spare does not grow.
static void window_grow(QuicRoute *route, const QuicPnSent *packet, embed_bool full)
{
    if (!full || (embed_i32)(packet->at_ms - route->since_ms) < 0 || // explicit casts: wrap-safe compares
        (route->recovers && (embed_i32)(packet->at_ms - route->recovery_ms) <= 0))
    {
        return;
    }
    if (route->window < route->threshold)
    {
        route->window += packet->size;
    }
    else
    {
        route->grown += packet->size;
        if (route->grown >= route->window)
        {
            route->grown -= route->window;
            route->window += PROTOCORE_QUIC_MAX_DATAGRAM;
        }
    }
    route->window = route->window < QUIC_WINDOW_MOST ? route->window : QUIC_WINDOW_MOST;
}

// True when the lost packets show persistent congestion (RFC 9002 sec 7.6.2). Two of them are then far apart in time,
// and no packet between them has an ACK. The last packet with an ACK before them went out at @p clear_ms.
static embed_bool route_is_dead(const QuicConnCtx *qc, const QuicPnTaken *lost, const QuicPnTaken *acked,
                                embed_bool any_clear, embed_u32 clear_ms)
{
    // Each time is an age here: the larger one is the older one.
    embed_u32 newest = 0xFFFFFFFFu;
    embed_u32 oldest = 0u;
    for (embed_word i = 0u; i < lost->count; i++)
    {
        const embed_u32 age = qc->now_ms - lost->out[i].at_ms;
        newest = age < newest ? age : newest;
    }
    embed_u32 stop = qc->now_ms - qc->route.known_ms; // a packet from before the first measure has no say
    if (any_clear && qc->now_ms - clear_ms < stop)
    {
        stop = qc->now_ms - clear_ms;
    }
    for (embed_word i = 0u; i < acked->count; i++)
    {
        const embed_u32 age = qc->now_ms - acked->out[i].at_ms;
        stop = age > newest && age < stop ? age : stop;
    }
    for (embed_word i = 0u; i < lost->count; i++)
    {
        const embed_u32 age = qc->now_ms - lost->out[i].at_ms;
        oldest = age <= stop && age > oldest ? age : oldest;
    }
    return (embed_bool)(qc->route.known && oldest > newest && oldest - newest > 3u * pto_base(qc));
}

// Take the losses into the window (RFC 9002 sec 7.3.2). One recovery period halves the window one time.
static void window_shrink(QuicConnCtx *qc, const QuicPnTaken *lost, embed_bool dead)
{
    QuicRoute *const route = &qc->route;
    embed_bool fresh = EMBED_FALSE;
    for (embed_word i = 0u; i < lost->count; i++)
    {
        const embed_u32 at = lost->out[i].at_ms;
        fresh = (embed_bool)(fresh || ((embed_i32)(at - route->since_ms) >= 0 && // explicit casts: wrap-safe compares
                                       (!route->recovers || (embed_i32)(at - route->recovery_ms) > 0)));
    }
    if (fresh)
    {
        route->recovers = EMBED_TRUE;
        route->recovery_ms = qc->now_ms;
        route->threshold = route->window / 2u;
        route->window = route->threshold > QUIC_WINDOW_LEAST ? route->threshold : QUIC_WINDOW_LEAST;
        route->grown = 0u;
    }
    if (dead)
    {
        route->window = QUIC_WINDOW_LEAST;
        route->recovers = EMBED_FALSE;
        route->rtt_least = route->rtt_last; // sec 5.2
    }
}

// End a number space. RFC 9002 sec 6.2.2: its packets are no more in flight, and the probe timer starts again without a
// backoff.
static void discard_space(QuicConnCtx *qc, int level)
{
    if (!qc->space[level].discarded)
    {
        qc->space[level].discarded = EMBED_TRUE;
        qc->space[level].tx = (QuicPnTx){.sent = {{.pn = 0u}}};
        qc->space[level].loss_armed = EMBED_FALSE;
        qc->pto_count = 0;
    }
}

// Look for lost packets of a number space. Their content goes out again, and the window takes the loss. @p acked has
// the packets that an ACK took just before.
static void find_losses(QuicConnCtx *qc, int level, const QuicPnTaken *acked, embed_bool any_clear, embed_u32 clear_ms)
{
    QuicPnSpace *const s = &qc->space[level];
    const embed_u32 smooth = qc->route.rtt_8 >> 3;
    const embed_u32 longer = smooth > qc->route.rtt_last ? smooth : qc->route.rtt_last;
    const embed_u32 wait = longer + (longer >> 3); // sec 6.1.2: 9/8 of it, and one millisecond at least
    QuicPnTaken lost = {.count = 0u};
    // Explicit cast: a space with an ACK or with an armed timer has a largest number of zero or more
    const embed_u32 next = pn_lost(&s->tx, (embed_u64)s->largest_acked, qc->now_ms, wait > 0u ? wait : 1u, &lost);
    s->loss_armed = (embed_bool)(next != 0u);
    s->loss_ms = qc->now_ms + next;
    if (lost.count != 0u)
    {
        window_shrink(qc, &lost, route_is_dead(qc, &lost, acked, any_clear, clear_ms));
        send_again(qc, level, lost.has);
    }
}

// Sec 13.3: "A sender SHOULD avoid retransmitting information from packets once they are acknowledged." The packets
// with an ACK can have content that went out before in other packets. Those packets then have no more need of it.
static void drop_copies(QuicConnCtx *qc, int level, const QuicPnTaken *acked)
{
    QuicPnTx *const tx = &qc->space[level].tx;
    for (embed_word i = 0u; i < acked->count; i++)
    {
        const embed_u32 control =
            acked->out[i].has.control & ~(CTL_BARE | (embed_u32)CTL_CRYPTO); // explicit cast: a flag
        for (embed_word k = 0u; k < PROTOCORE_QUIC_INFLIGHT; k++)
        {
            QuicPnSent *const entry = &tx->sent[k];
            if (entry->pn < acked->out[i].pn && (entry->has.control & control) != 0u)
            {
                entry->has.control = (entry->has.control & ~control) | CTL_BARE;
            }
        }
    }
    for (embed_word i = 0u; level == QUIC_ENC_APP && i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        const embed_u32 bit = 1u << i;
        const QuicStream *const st = &qc->streams[i];
        const embed_bool out = (embed_bool)(st->tx_sent > 0u || st->tx_fin_sent || st->tx_reset_sent);
        if ((acked->has.streams & bit) != 0u && out && (pn_streams_from(tx, st->tx_pass) & bit) == 0u)
        {
            pn_forget(tx, (QuicPnContent){.streams = bit}); // each packet of this pass has its ACK
        }
    }
}

// Take an ACK frame. It ends the wait for the packets in it, it can give a measure of the path, and it shows the lost
// ones.
static void handle_ack(QuicConnCtx *qc, int level, const QuicFrameHeader *f)
{
    QuicPnSpace *const s = &qc->space[level];
    if (f->ack.largest >= s->next_pn)
    {
        // Sec 13.1: an ACK of a packet that did not go out.
        queue_close(qc, QUIC_ERR_PROTOCOL_VIOLATION, f->type, EMBED_FALSE);
        return;
    }
    const embed_bool newer =
        (embed_bool)((embed_i64)f->ack.largest > s->largest_acked); // explicit cast: it has 62 bits
    const embed_bool full = (embed_bool)(in_flight(qc) + PROTOCORE_QUIC_MAX_DATAGRAM > qc->route.window);
    const embed_bool any_clear = s->acked_any;
    const embed_u32 clear_ms = s->acked_ms;
    QuicPnTaken acked = {.count = 0u};
    pn_acked(&s->tx, &f->ack, &acked);
    s->largest_acked = newer ? (embed_i64)f->ack.largest : s->largest_acked; // explicit cast: it has 62 bits

    // RFC 9002 sec 5.1: a measure needs the largest number, new in this frame, and one new packet that needs an ACK.
    // The last packet of all can be one that needs none, and the space has its time also.
    embed_bool timed = (embed_bool)(newer && acked.count != 0u && f->ack.largest + 1u == s->next_pn);
    embed_u32 at_ms = s->last_ms;
    for (embed_word i = 0u; i < acked.count; i++)
    {
        const QuicPnSent *const packet = &acked.out[i];
        if (newer && packet->pn == f->ack.largest)
        {
            timed = EMBED_TRUE;
            at_ms = packet->at_ms;
        }
        if (!s->acked_any || (embed_i32)(packet->at_ms - s->acked_ms) > 0) // explicit cast: a wrap-safe compare
        {
            s->acked_any = EMBED_TRUE;
            s->acked_ms = packet->at_ms;
        }
        window_grow(&qc->route, packet, full);
    }
    if (timed && (embed_i32)(at_ms - qc->route.since_ms) >= 0) // explicit cast: a wrap-safe compare
    {
        // Sec 19.3: the client gives the delay in microseconds, with a scale. The Initial packets get their ACK at
        // once.
        const embed_u64 scale = qc->tls.peer.ack_delay_exponent;
        const embed_u64 units = f->ack.delay < (1ULL << 32) ? f->ack.delay : (1ULL << 32);
        const embed_u64 delay = (units << scale) / 1000u;
        const embed_u32 delay_ms =
            delay < QUIC_RTT_MOST_MS ? (embed_u32)delay : QUIC_RTT_MOST_MS; // explicit cast: bounded
        route_measure(qc, qc->now_ms - at_ms, level == QUIC_ENC_INITIAL ? 0u : delay_ms);
    }
    if (acked.count != 0u)
    {
        qc->pto_count = 0; // sec 6.2.1
        s->probe = EMBED_FALSE;
    }
    drop_copies(qc, level, &acked);
    find_losses(qc, level, &acked, any_clear, clear_ms);
    for (embed_word i = 0u; level == QUIC_ENC_APP && i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        settle_stream(qc, i);
    }
}

// RFC 9000 sec 12.4: an Initial or a Handshake packet has only the frames of the handshake. Anyone can make an Initial
// packet, because its keys come from the packet itself. A server sends NEW_TOKEN and HANDSHAKE_DONE, and a client does
// not.
static embed_bool frame_allowed(int level, embed_u64 type)
{
    if (level == QUIC_ENC_APP)
    {
        return (embed_bool)(type != QUIC_FT_NEW_TOKEN && type != QUIC_FT_HANDSHAKE_DONE);
    }
    return (embed_bool)(type == QUIC_FT_PING || type == QUIC_FT_ACK || type == QUIC_FT_ACK_ECN ||
                        type == QUIC_FT_CRYPTO || type == QUIC_FT_CONNECTION_CLOSE);
}

// Tell the client that its connection ID @p sequence has no more use here. The frame goes out again until its ACK.
static void retire_id(QuicConnCtx *qc, embed_u64 sequence)
{
    const embed_u32 busy = qc->control_due | pn_waiting(&qc->space[QUIC_ENC_APP].tx).control;
    for (embed_word i = 0u; i < QUIC_RETIRES; i++)
    {
        const embed_u32 bit = (embed_u32)CTL_RETIRE_ID << i; // explicit cast: the flags of the member
        if ((busy & bit) == 0u)
        {
            qc->id_retire[i] = sequence;
            qc->control_due |= bit;
            return;
        }
    }
    refuse_frame(qc, PROTOCORE_QUIC_ERR_ID_LIMIT, QUIC_FT_NEW_CONNECTION_ID); // sec 5.1.2
}

// Take a connection ID of the client (sec 5.1.2 and sec 19.15). The IDs that it takes back go first. Thus the new one
// has room. The packets to the client then have an ID that is still good.
static void handle_new_id(QuicConnCtx *qc, const QuicNewIdFrame *f)
{
    if (qc->dcid_len == 0u)
    {
        refuse_frame(qc, QUIC_ERR_PROTOCOL_VIOLATION, QUIC_FT_NEW_CONNECTION_ID); // sec 19.15: it uses an empty ID
        return;
    }
    if (pn_duplicate(&qc->ids_came, f->sequence))
    {
        return;
    }
    pn_came(&qc->ids_came, f->sequence);
    qc->ids_retired = f->retire > qc->ids_retired ? f->retire : qc->ids_retired;
    embed_word room = QUIC_PEER_IDS;
    for (embed_word i = 0u; i < QUIC_PEER_IDS; i++)
    {
        QuicPeerId *const entry = &qc->ids[i];
        if (entry->len != 0u && entry->sequence < qc->ids_retired)
        {
            retire_id(qc, entry->sequence);
            entry->len = 0u;
        }
        room = entry->len == 0u ? i : room;
    }
    if (f->sequence < qc->ids_retired)
    {
        retire_id(qc, f->sequence);
        return;
    }
    if (room == QUIC_PEER_IDS)
    {
        refuse_frame(qc, PROTOCORE_QUIC_ERR_ID_LIMIT, QUIC_FT_NEW_CONNECTION_ID); // sec 5.1.1
        return;
    }
    const embed_bool lost = (embed_bool)(qc->ids[qc->id_now].len == 0u);
    qc->ids[room].sequence = f->sequence;
    qc->ids[room].len = f->id_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->ids[room].id, .src = f->id, .bytes = f->id_len);
    if (lost)
    {
        // The packets to the client have the new ID from here on.
        qc->id_now = (embed_u8)room; // explicit cast: below QUIC_PEER_IDS
        qc->dcid_len = f->id_len;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = qc->dcid, .src = f->id, .bytes = f->id_len);
    }
}

// ---------------------------------------------------------------------------
// The paths of the connection (RFC 9000 sec 8.2 and sec 9)
// ---------------------------------------------------------------------------

// The path of the address @p peer, or QUIC_PATHS.
static embed_u8 path_find(const QuicConnCtx *qc, const QuicPeer *peer)
{
    embed_u8 at = 0u;
    while (at < QUIC_PATHS && !(qc->path[at].used && qc->path[at].peer.port == peer->port &&
                                EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = qc->path[at].peer.ip, .other = peer->ip,
                                           .cap = PROTOCORE_IP_STR_MAX)))
    {
        at++;
    }
    return at;
}

// Start the test of a path, or let the one that runs go on.
static void path_test(QuicPath *path)
{
    if (path->test)
    {
        return;
    }
    path->test = EMBED_TRUE;
    path->ask = EMBED_TRUE;
    path->armed = EMBED_FALSE;
    path->late = EMBED_FALSE;
    path->asks = 0u;
}

// Give a new address the entry that is not in use, and not the last good one. No packet waits for that one but an
// answer.
static embed_u8 path_take(QuicConnCtx *qc, const QuicPeer *peer)
{
    embed_u8 at = 0u;
    while (at == qc->path_now || at == qc->path_good)
    {
        at++;
    }
    embed_u8 left = 0u;
    for (embed_u8 i = 0u; i < qc->answers; i++)
    {
        if (qc->answer[i].path != at)
        {
            qc->answer[left] = qc->answer[i];
            left++;
        }
    }
    qc->answers = left;
    qc->path[at] = (QuicPath){.peer = *peer, .used = EMBED_TRUE};
    return at;
}

// The client moved to the path of the packet (sec 9.3). Its address gets a test, and the one before it gets one also
// (sec 9.3.3).
static void path_move(QuicConnCtx *qc)
{
    path_test(&qc->path[qc->path_now]);
    qc->path_now = qc->path_in;
    if (qc->path[qc->path_now].proven)
    {
        qc->path_good = qc->path_now;
        return;
    }
    path_test(&qc->path[qc->path_now]);
}

// The path in use passed its test. RFC 9000 sec 9.4: its measures start again, unless only the port is new.
static void path_settle(QuicConnCtx *qc)
{
    const QuicPeer *const before = &qc->path[qc->path_good].peer;
    const QuicPeer *const after = &qc->path[qc->path_now].peer;
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = before->ip, .other = after->ip, .cap = PROTOCORE_IP_STR_MAX))
    {
        route_begin(qc);
    }
    qc->path_good = qc->path_now;
}

// Take the answer of the client to a test. It counts on each path (sec 8.2.3). Where the datagram of the question was
// small, the path gets one more test with a large one.
static void path_answered(QuicConnCtx *qc, const embed_u8 *data)
{
    for (embed_u8 i = 0u; i < QUIC_PATHS; i++)
    {
        QuicPath *const path = &qc->path[i];
        for (embed_u8 k = 0u; path->test && k < path->asks; k++)
        {
            if (!protocore_octets_eq(path->asked[k].data, data, PROTOCORE_QUIC_PATH_DATA_LEN))
            {
                continue;
            }
            path->proven = EMBED_TRUE;
            path->test = EMBED_FALSE;
            path->ask = EMBED_FALSE;
            if (!path->asked[k].whole)
            {
                path_test(path);
            }
            else if (i == qc->path_now)
            {
                path_settle(qc);
            }
        }
    }
}

// The Probe Timeout for a path test: the one of the path in use, or the one of a new path where that is longer.
static embed_u32 path_period(const QuicConnCtx *qc)
{
    const embed_u32 now = pto_base(qc);
    return now > 3u * QUIC_FIRST_RTT_MS ? now : 3u * QUIC_FIRST_RTT_MS;
}

// Move the tests of the paths on. A second question goes out after one Probe Timeout. The test ends two later, and the
// packets then go to the last good path again (sec 9.3.2).
static void path_timeout(QuicConnCtx *qc, embed_u32 now_ms)
{
    for (embed_u8 i = 0u; i < QUIC_PATHS; i++)
    {
        QuicPath *const path = &qc->path[i];
        if (!path->test)
        {
            continue;
        }
        if (!path->armed)
        {
            path->armed = EMBED_TRUE;
            path->due_ms = now_ms + path_period(qc);
        }
        else if ((embed_i32)(now_ms - path->due_ms) < 0) // explicit cast: a wrap-safe compare
        {
            continue;
        }
        else if (!path->late)
        {
            path->late = EMBED_TRUE;
            path->ask = EMBED_TRUE;
            path->due_ms = now_ms + 2u * path_period(qc);
        }
        else
        {
            path->test = EMBED_FALSE;
            path->ask = EMBED_FALSE;
            qc->path_now = i == qc->path_now ? qc->path_good : qc->path_now;
        }
    }
}

// Do what one frame asks. False when bytes before its data did not come yet.
static embed_bool act_on_frame(QuicConnCtx *qc, int level, const QuicFrameHeader *f)
{
    switch (f->type)
    {
    case QUIC_FT_CRYPTO:
        return handle_crypto(qc, level, f);
    case QUIC_FT_ACK:
    case QUIC_FT_ACK_ECN:
        handle_ack(qc, level, f);
        break;
    case QUIC_FT_CONNECTION_CLOSE:
    case QUIC_FT_CONNECTION_CLOSE_APP:
        qc->draining = EMBED_TRUE;
        qc->closed = EMBED_TRUE;
        break;
    case QUIC_FT_MAX_DATA:
        qc->tx_limit = f->max_data.max > qc->tx_limit ? f->max_data.max : qc->tx_limit;
        break;
    case QUIC_FT_RESET_STREAM:
        handle_reset(qc, &f->stream_ctl);
        break;
    case QUIC_FT_STOP_SENDING:
    case QUIC_FT_MAX_STREAM_DATA:
        handle_stream_ctl(qc, f->type, &f->stream_ctl);
        break;
    case QUIC_FT_NEW_CONNECTION_ID:
        handle_new_id(qc, &f->new_id);
        break;
    case QUIC_FT_RETIRE_CONNECTION_ID:
        // Sec 19.16: this server gives one id, and the packet that has the frame goes to it. Thus no id can retire.
        refuse_frame(qc, QUIC_ERR_PROTOCOL_VIOLATION, f->type);
        break;
    case QUIC_FT_PATH_CHALLENGE:
        if (qc->answers < QUIC_PATH_ANSWERS) // sec 8.2.2: the client sends more of them where it has no answer
        {
            QuicPathAnswer *const answer = &qc->answer[qc->answers];
            answer->path = qc->path_in;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = answer->data, .src = f->path.data,
                       .bytes = PROTOCORE_QUIC_PATH_DATA_LEN);
            qc->answers++;
        }
        break;
    case QUIC_FT_PATH_RESPONSE:
        path_answered(qc, f->path.data);
        break;
    default:
        if (f->type >= QUIC_FT_STREAM && f->type <= QUIC_FT_STREAM + 7u)
        {
            return handle_stream(qc, f);
        }
        break; // the server keeps no state for the other frames
    }
    return EMBED_TRUE;
}

// What the frames of one packet gave.
typedef struct
{
    embed_bool ack_eliciting; ///< the packet needs an ACK
    embed_bool gap;           ///< it has data that is after data that did not come yet
    embed_bool moves;         ///< it has a frame that is not a probing frame (sec 9.1)
} PacketVerdict;

// Process the frames in one decrypted packet. The function stops at a fatal connection error.
static PacketVerdict process_frames(QuicConnCtx *qc, int level, const embed_u8 *p, embed_word len)
{
    PacketVerdict verdict = {.ack_eliciting = EMBED_FALSE, .gap = EMBED_FALSE};
    embed_word off = 0;
    const embed_bool closing = qc->close_queued;
    while (off < len && (closing || !qc->close_queued))
    {
        if (p[off] == QUIC_FT_PADDING)
        {
            off++;
            continue;
        }
        QuicFrameHeader f;
        const embed_word n = QuicFrame.parse(quic_frame_work, p + off, len - off, &f);
        if (!n)
        {
            // Undecodable frame: a transport FRAME_ENCODING_ERROR (RFC 9000 sec 20.1). Report it.
            queue_close(qc, QUIC_ERR_FRAME_ENCODING, 0, EMBED_FALSE);
            return verdict;
        }
        off += n;
        if (!frame_allowed(level, f.type))
        {
            queue_close(qc, QUIC_ERR_PROTOCOL_VIOLATION, f.type, EMBED_FALSE);
            return verdict;
        }
        if (f.type != QUIC_FT_ACK && f.type != QUIC_FT_ACK_ECN && f.type != QUIC_FT_CONNECTION_CLOSE &&
            f.type != QUIC_FT_CONNECTION_CLOSE_APP)
        {
            verdict.ack_eliciting = EMBED_TRUE;
        }
        if (f.type != QUIC_FT_PATH_CHALLENGE && f.type != QUIC_FT_PATH_RESPONSE && f.type != QUIC_FT_NEW_CONNECTION_ID)
        {
            verdict.moves = EMBED_TRUE;
        }
        // Sec 10.2.1: after our own close, only the close of the peer has effect.
        if (closing && f.type != QUIC_FT_CONNECTION_CLOSE && f.type != QUIC_FT_CONNECTION_CLOSE_APP)
        {
            continue;
        }
        if (!act_on_frame(qc, level, &f))
        {
            verdict.gap = EMBED_TRUE;
        }
    }
    return verdict;
}

// Skip the Token field of an Initial packet (RFC 9000 sec 17.2.2), and move *off forward. False if malformed.
static embed_bool skip_initial_token(const embed_u8 *dg, embed_word len, embed_word *off)
{
    embed_u64 tok_len = 0;
    embed_word c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, dg + *off, len - *off, &tok_len, &c);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    *off += c;
    if (tok_len > len - *off)
    {
        return EMBED_FALSE;
    }
    *off += (embed_word)tok_len; // explicit cast: the datagram bounds the length
    return EMBED_TRUE;
}

// Parse the header (long or short) of one packet. Fill the fields that the code needs to find and unprotect it. Returns
// false on a malformed header, or an unsupported type/version (drop the packet).
static embed_bool parse_packet_header(const QuicConnCtx *qc, const embed_u8 *dg, embed_word len, embed_bool is_long,
                                      int *level, embed_word *pn_offset, embed_word *pkt_len, embed_u64 *payload_length,
                                      embed_bool *foreign)
{
    if (!is_long)
    {
        // Short header: DCID length is our locally chosen scid_len; the packet runs to datagram end.
        *level = QUIC_ENC_APP;
        *pn_offset = 1 + qc->scid_len;
        if (*pn_offset >= len)
        {
            return EMBED_FALSE;
        }
        *payload_length = len - *pn_offset;
        *pkt_len = len;
        return EMBED_TRUE;
    }

    QuicLongHeader h;
    embed_bool quic_packet_ok = QuicPacket.parse_long_header(quic_packet_work, dg, len, &h);
    if (!quic_packet_ok)
    {
        return EMBED_FALSE;
    }
    if (h.version == 0 || h.version != QUIC_VERSION_1)
    {
        return EMBED_FALSE; // Version Negotiation is a client concern; drop unknown versions
    }
    if (h.type == QUIC_LP_INITIAL)
    {
        *level = QUIC_ENC_INITIAL;
    }
    else if (h.type == QUIC_LP_HANDSHAKE)
    {
        *level = QUIC_ENC_HANDSHAKE;
    }
    else
    {
        return EMBED_FALSE; // 0-RTT / Retry not supported
    }

    embed_word off = h.hdr_len;
    if (*level == QUIC_ENC_INITIAL && !skip_initial_token(dg, len, &off))
    {
        return EMBED_FALSE;
    }
    embed_word c = 0;
    embed_bool quic_varint_ok = QuicVarint.decode(quic_varint_work, dg + off, len - off, payload_length, &c);
    if (!quic_varint_ok)
    {
        return EMBED_FALSE;
    }
    off += c;
    *pn_offset = off;
    // The length has 62 bits. Thus the compare comes before the sum, which can go past a word.
    if (*payload_length > len - off)
    {
        return EMBED_FALSE;
    }
    *pkt_len = off + (embed_word)*payload_length; // explicit cast: the datagram bounds the length
    // Sec 7.2: "if subsequent Initial packets include a different Source Connection ID, they MUST be discarded"
    *foreign = (embed_bool)(*level == QUIC_ENC_INITIAL &&
                            !(h.scid_len == qc->dcid_len && protocore_octets_eq(h.scid, qc->dcid, h.scid_len)));
    return EMBED_TRUE;
}

// Open one 1-RTT packet. The Key Phase bit selects the keys (RFC 9001 sec 6). A packet that opens with the next keys is
// a key update of the client. The write keys then move before an ACK of the packet goes out (sec 6.2). The header
// protection has the same key in each phase. The result is the length of the plaintext, or (embed_word)-1.
static embed_word app_unprotect(QuicConnCtx *qc, embed_u8 *pkt, embed_word pn_offset, embed_word length,
                                embed_u8 *plain, embed_u64 *pn)
{
    QuicPacketKeys *const sets = qc->tls.ap_client;
    const embed_u8 pn_len = QuicCrypto.header_unprotect(quic_crypto_work, pkt, pn_offset, length,
                                                        qc->space[QUIC_ENC_APP].rx.largest, &sets[0], EMBED_FALSE, pn);
    if (pn_len == 0u)
    {
        return (embed_word)-1;
    }
    const embed_u8 phase = (pkt[0] & 0x04u) != 0u ? 1u : 0u;
    const embed_word pt =
        QuicCrypto.payload_open(quic_crypto_work, pkt, pn_offset + pn_len, length - pn_len, *pn, &sets[phase], plain);
    if (pt == (embed_word)-1)
    {
        return pt;
    }
    if (phase == qc->tls.key_phase)
    {
        qc->phase_rx_pn = *pn < qc->phase_rx_pn ? *pn : qc->phase_rx_pn;
    }
    else if (!qc->phase_old)
    {
        phase_move(qc, *pn);
    }
    else if (*pn > qc->phase_rx_pn)
    {
        // Sec 6.4: old keys on a packet that is later than one with new keys
        quic_conn_close_transport(qc, PROTOCORE_QUIC_ERR_KEY_UPDATE);
    }
    return pt;
}

// Decrypt and process one packet at datagram offset; returns bytes consumed (0 to stop the datagram). The packet has
// one octet or more. @p whole is the length of the datagram, and @p peer is the address that it came from.
static embed_word recv_packet(QuicConnCtx *qc, const QuicPeer *peer, const embed_u8 *dg, embed_word len,
                              embed_word whole)
{
    embed_bool quic_packet_ok = QuicPacket.is_long_header(quic_packet_work, dg[0]);
    embed_bool is_long = quic_packet_ok;

    int level = 0;
    embed_word pn_offset = 0;
    embed_word pkt_len = 0; // total on-wire bytes of this packet
    embed_u64 payload_length = 0;
    embed_bool foreign = EMBED_FALSE;
    if (!parse_packet_header(qc, dg, len, is_long, &level, &pn_offset, &pkt_len, &payload_length, &foreign))
    {
        return 0;
    }

    if (is_long && level == QUIC_ENC_INITIAL && (whole < PROTOCORE_QUIC_INITIAL_MIN || foreign))
    {
        return pkt_len; // sec 14.1: an Initial packet in a small datagram has no effect
    }

    // RFC 9001 sec 4.9 and 5.7: the keys of a space that ended have no use, and a 1-RTT packet waits for the end of the
    // handshake. The peer sends a dropped packet again.
    if (qc->space[level].discarded || (level == QUIC_ENC_APP && !qc->established))
    {
        return is_long ? pkt_len : 0;
    }
    QuicPacketKeys *const keys = open_keys(qc, level);
    if (!keys)
    {
        return 0; // keys for this level are not available yet
    }

    // Unprotect on a copy. Thus a failed decrypt does not corrupt the coalesced packets after it. The engine runs
    // sequentially on one task. Thus the scratch is a shared static (not reentrant).
    static embed_u8 work[PROTOCORE_QUIC_MAX_DATAGRAM];
    static embed_u8 plain[PROTOCORE_QUIC_MAX_DATAGRAM];
    if (pkt_len > EMBED_SIZEOF(work))
    {
        return 0;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work, .src = dg, .bytes = pkt_len);
    embed_u64 pn = 0;
    // Explicit cast: the parse of the header proved the length against the datagram
    const embed_word length = (embed_word)payload_length;
    const embed_word pt = is_long ? QuicCrypto.packet_unprotect(quic_crypto_work, work, pn_offset, length,
                                                                qc->space[level].rx.largest, keys, is_long, plain, &pn)
                                  : app_unprotect(qc, work, pn_offset, length, plain, &pn);
    if (pt == (embed_word)-1)
    {
        qc->open_failed++;
        if (qc->open_failed > QUIC_OPEN_FAILED_MAX)
        {
            quic_conn_close_transport(qc, PROTOCORE_QUIC_ERR_AEAD_LIMIT); // RFC 9001 sec 6.6
        }
        return is_long ? pkt_len : 0; // drop this packet, keep parsing later coalesced ones
    }

    // RFC 9000 sec 17.2 / 17.3.1: the Reserved Bits are zero. work[0] is the unprotected first byte, and the AEAD check
    // of the packet passed before this point. Thus the peer set a non-zero value, and it is not a bit flipped in
    // flight. Long headers reserve 0x0c, short headers 0x18.
    embed_u8 reserved_mask = 0x18;
    if (is_long)
    {
        reserved_mask = 0x0c;
    }
    if (work[0] & reserved_mask)
    {
        quic_conn_close_transport(qc, QUIC_ERR_PROTOCOL_VIOLATION);
        return 0;
    }

    if (pn_duplicate(&qc->space[level].rx, pn))
    {
        return pkt_len; // sec 12.3: a packet has effect one time
    }

    // A received Handshake packet validates the address of the client (lifts anti-amplification).
    if (level == QUIC_ENC_HANDSHAKE)
    {
        qc->path[qc->path_now].proven = EMBED_TRUE;
        discard_space(qc, QUIC_ENC_INITIAL);
    }
    if (qc->path_in == QUIC_PATHS)
    {
        // The packet opened. Thus the client sent it, and its address is a path of the connection.
        qc->path_in = path_take(qc, peer);
        qc->path[qc->path_in].came = whole;
    }

    // The connection has no buffer for data with a gap before it. Such a packet counts as lost: it gets no ACK, and the
    // peer sends its content again (sec 13.1). The other frames of it can have effect two times with no harm.
    const PacketVerdict verdict = process_frames(qc, level, plain, pt);
    qc->idle_again = EMBED_TRUE; // sec 10.1: a packet that the engine processed starts the idle time again
    qc->idle_sent = EMBED_FALSE;
    if (qc->close_sent && !qc->draining)
    {
        // Sec 10.2.1: the close goes out again for a packet of the client. The first, second, fourth, eighth and so on
        // get it. Thus the two ends do not answer each other with no end.
        qc->close_asks++;
        qc->close_sent = (embed_bool)((qc->close_asks & (qc->close_asks - 1u)) != 0u);
        return pkt_len;
    }
    if (level == QUIC_ENC_APP && verdict.moves && pn >= qc->path_next)
    {
        // Sec 9.3: only the packet with the highest number moves the connection.
        qc->path_next = pn + 1u;
        if (qc->path_in != qc->path_now)
        {
            path_move(qc);
        }
    }
    if (!verdict.gap)
    {
        pn_came(&qc->space[level].rx, pn);
        qc->space[level].ack_eliciting_rx = (embed_bool)(qc->space[level].ack_eliciting_rx || verdict.ack_eliciting);
    }

    return pkt_len;
}

// True when the packet @p next has the Destination Connection ID of the first packet of its datagram. Sec 12.2: a
// receiver ignores a packet with another one. The first packet passed the check of its header, and it is the same
// packet where
// @p next is the start.
static embed_bool same_id(const QuicConnCtx *qc, const embed_u8 *first, const embed_u8 *next, embed_word len)
{
    if (first == next)
    {
        return EMBED_TRUE;
    }
    const embed_bool is_long =
        (embed_bool)((next[0] & 0x80u) != 0u); // only a packet with a long header comes before it
    const embed_u8 id_len = first[5];
    const embed_word head = (is_long ? 6u : 1u) + (embed_word)id_len;
    return (embed_bool)(len > head && (is_long ? next[5] : qc->scid_len) == id_len &&
                        protocore_octets_eq(next + (is_long ? 6u : 1u), first + 6, id_len));
}

static embed_bool quic_conn_take(QuicConnCtx *qc, const QuicPeer *peer, const embed_u8 *datagram, embed_word len)
{
    qc->now_ms = QuicConnV.timeout_args.now_ms;
    // Sec 9: a client has one address until the end of the handshake. Sec 10.2.2: nothing has effect after its close.
    qc->path_in = path_find(qc, peer);
    if (qc->draining || (!qc->established && qc->path_in != qc->path_now))
    {
        return EMBED_FALSE;
    }
    if (qc->path_in != QUIC_PATHS)
    {
        qc->path[qc->path_in].came += len;
    }
    embed_word off = 0;
    embed_bool any = EMBED_FALSE;
    while (off < len && same_id(qc, datagram, datagram + off, len - off))
    {
        embed_word n = recv_packet(qc, peer, datagram + off, len - off, len);
        if (!n)
        {
            break;
        }
        any = EMBED_TRUE;
        off += n;
    }
    return any;
}

// --- Send path -------------------------------------------------------------------------------

// True when a packet that needs an ACK can go out. RFC 9002 sec 7: the octets in flight stay in the window, and the
// packet counts as a whole datagram. Sec 7.5: the window does not stop a probe.
static embed_bool window_has_room(const QuicConnCtx *qc, int level)
{
    const QuicPnSpace *const s = &qc->space[level];
    return (embed_bool)(s->probe ||
                        (pn_room(&s->tx) && in_flight(qc) + PROTOCORE_QUIC_MAX_DATAGRAM <= qc->route.window));
}

// Prepare a probe (RFC 9002 sec 6.2.4) in a space with packets in flight. It has new data, or the content of the oldest
// packet where nothing new waits. A full table gives the entry of its oldest packet, and the content of that one goes
// out again.
static void probe_prepare(QuicConnCtx *qc, int level)
{
    QuicPnSpace *const s = &qc->space[level];
    const embed_word oldest = pn_oldest(&s->tx);
    const QuicPnContent has = s->tx.sent[oldest].has;
    if (!pn_room(&s->tx))
    {
        s->tx.sent[oldest] = (QuicPnSent){.pn = 0u};
    }
    repeat(qc, level, has);
}

// Append the owed ACK frame for space @p s (RFC 9000 sec 13.2); returns bytes written.
static embed_word build_ack_frame(const embed_u8 *work, QuicPnSpace *s, embed_u8 *buf, embed_word cap)
{
    if (!s->ack_eliciting_rx)
    {
        return 0;
    }
    const embed_word n = QuicFrame.build_ack_ranges(work, buf, cap, s->rx.largest, s->rx.seen);
    if (n)
    {
        s->ack_eliciting_rx = EMBED_FALSE;
    }
    return n;
}

// Append the CRYPTO flight for INITIAL/HANDSHAKE (ServerHello / EE..Finished). Returns the bytes written, and notes the
// frame in @p has.
static embed_word build_crypto_frame(const embed_u8 *work, const QuicConnCtx *qc, int level, QuicPnSpace *s,
                                     embed_u8 *buf, embed_word cap, QuicPnContent *has)
{
    if (level != QUIC_ENC_INITIAL && level != QUIC_ENC_HANDSHAKE)
    {
        return 0;
    }
    embed_word flen = 0;
    QuicTlsServerV.flight_args.qt = &qc->tls;
    QuicTlsServerV.flight_args.level = level;
    QuicTlsServerV.flight_args.len = &flen;
    QuicTlsServer.flight(work);
    const embed_u8 *flight = QuicTlsServerV.bytes;
    if (s->crypto_tx_off >= flen)
    {
        return 0; // all of the flight went out
    }
    embed_word remain = flen - (embed_word)s->crypto_tx_off;
    // Leave room for the CRYPTO frame header (type + offset + length varints, <= 1+8+8).
    embed_word room = (cap > 20) ? (cap - 20) : 0;
    embed_word take = remain < room ? remain : room;
    if (!take)
    {
        return 0;
    }
    embed_word quic_frame_n = QuicFrame.build_crypto(work, buf, cap, s->crypto_tx_off, flight + s->crypto_tx_off, take);
    embed_word n = quic_frame_n; // the frame fits, because the room above holds its header
    s->crypto_tx_off += take;
    has->control |= CTL_CRYPTO;
    return n;
}

// Append one control frame of the connection; returns bytes written.
static embed_word build_control_frame(const embed_u8 *work, const QuicConnCtx *qc, embed_u32 frame, embed_u8 *buf,
                                      embed_word cap)
{
    switch (frame)
    {
    case CTL_HANDSHAKE_DONE:
        return QuicFrame.build_handshake_done(work, buf, cap);
    case CTL_MAX_DATA:
        return QuicFrame.build_max_data(work, buf, cap, qc->rx_limit);
    case CTL_MAX_STREAMS_BIDI:
        return QuicFrame.build_max_streams(work, buf, cap, EMBED_FALSE, qc->bidi.limit);
    case CTL_MAX_STREAMS_UNI:
        return QuicFrame.build_max_streams(work, buf, cap, EMBED_TRUE, qc->uni.limit);
    default: // one of the QUIC_RETIRES bits from CTL_RETIRE_ID on
        break;
    }
    embed_word at = 0u;
    while (frame != ((embed_u32)CTL_RETIRE_ID << at)) // explicit cast: the flags of the member
    {
        at++;
    }
    return QuicFrame.build_retire_id(work, buf, cap, qc->id_retire[at]);
}

// The bytes of the stream that can go out now: the limits of the client, and the room of the packet (sec 4.1). A byte
// that went out before does not count against the limit of the connection again.
static embed_word sendable(const QuicConnCtx *qc, const QuicStream *st, embed_word room)
{
    const embed_u64 next = st->tx_base + st->tx_sent;
    const embed_u64 remain = st->tx_have - st->tx_sent;
    const embed_u64 on_stream = st->tx_limit > next ? st->tx_limit - next : 0u;
    const embed_u64 on_conn = (st->tx_high - next) + (qc->tx_limit - qc->tx_total);
    embed_u64 take = remain < room ? remain : room;
    take = on_stream < take ? on_stream : take;
    take = on_conn < take ? on_conn : take;
    return (embed_word)take; // Explicit cast: the value is not more than room
}

// Append the frames of the stream entry @p i: a RESET_STREAM, a STOP_SENDING, or data. Returns bytes written.
static embed_word build_stream_frames(const embed_u8 *work, QuicConnCtx *qc, embed_word i, embed_u8 *buf,
                                      embed_word cap, QuicPnContent *has)
{
    QuicStream *const st = &qc->streams[i];
    embed_word p = 0;
    if (st->stop && !st->stop_sent && !st->rx_fin)
    {
        p = QuicFrame.build_stop_sending(work, buf, cap, st->id, st->stop_error);
        st->stop_sent = (embed_bool)(p > 0u);
    }
    if (st->tx_reset)
    {
        const embed_word n = st->tx_reset_sent ? 0u
                                               : QuicFrame.build_reset_stream(work, buf + p, cap - p, st->id,
                                                                              st->reset_error, st->tx_high);
        st->tx_reset_sent = (embed_bool)(st->tx_reset_sent || n > 0u);
        p += n;
    }
    else
    {
        // The frame header has 24 bytes at most: the type, and three varints of the id, the offset and the length.
        const embed_word take = sendable(qc, st, cap - p > 24u ? cap - p - 24u : 0u);
        const embed_bool fin = (embed_bool)(st->tx_fin && !st->tx_fin_sent && st->tx_sent + take == st->tx_have);
        const embed_word n = take > 0u || fin
                                 ? QuicFrame.build_stream(work, buf + p, cap - p, st->id, st->tx_base + st->tx_sent,
                                                          st->tx + st->tx_sent, take, fin)
                                 : 0u;
        if (n > 0u)
        {
            p += n;
            st->tx_sent += take;
            st->tx_fin_sent = fin; // nothing goes out behind a FIN
            const embed_u64 out = st->tx_base + st->tx_sent;
            if (out > st->tx_high)
            {
                qc->tx_total += out - st->tx_high;
                st->tx_high = out;
            }
        }
    }
    has->streams |= p > 0u ? 1u << i : 0u;
    return p;
}

// True when a path test or an answer to one needs a packet on the path @p at.
static embed_bool path_speaks(const QuicConnCtx *qc, embed_u8 at)
{
    embed_bool speaks = qc->path[at].ask;
    for (embed_u8 i = 0u; i < qc->answers; i++)
    {
        speaks = (embed_bool)(((embed_u32)speaks | (embed_u32)(qc->answer[i].path == at)) != 0u);
    }
    return speaks;
}

// Append the answers and the question of the path that the packet goes to. Sec 13.3: a PATH_RESPONSE goes out one time,
// and the client asks again if it got lost.
static embed_word build_path_frames(const embed_u8 *work, QuicConnCtx *qc, embed_u8 *buf, embed_word cap)
{
    QuicPath *const path = &qc->path[qc->path_out];
    embed_word p = 0u;
    embed_u8 left = 0u;
    for (embed_u8 i = 0u; i < qc->answers; i++)
    {
        const embed_word n = qc->answer[i].path == qc->path_out
                                 ? QuicFrame.build_path_response(work, buf + p, cap - p, qc->answer[i].data)
                                 : 0u;
        if (n == 0u)
        {
            qc->answer[left] = qc->answer[i];
            left++;
        }
        p += n;
    }
    qc->answers = left;
    if (path->ask)
    {
        // Sec 8.2.1: each question has data that no one can predict. An entry stays until its test ends.
        QuicPathAsk *const ask = &path->asked[path->asks];
        const embed_word n = qc->draw(ask->data, PROTOCORE_QUIC_PATH_DATA_LEN)
                                 ? QuicFrame.build_path_challenge(work, buf + p, cap - p, ask->data)
                                 : 0u;
        path->ask = (embed_bool)(n == 0u);
        path->asks = (embed_u8)(path->asks + (n == 0u ? 0u : 1u)); // explicit cast: at most QUIC_PATH_ASKS
        p += n;
    }
    return p;
}

// Append the control frames and the stream frames of a 1-RTT packet; returns bytes written.
static embed_word build_app_frames(const embed_u8 *work, QuicConnCtx *qc, embed_u8 *buf, embed_word cap,
                                   QuicPnContent *has)
{
    embed_word p = 0;
    for (embed_u32 left = qc->control_due; left != 0u; left &= left - 1u)
    {
        const embed_u32 frame = left & (~left + 1u); // the lowest set bit
        const embed_word n = build_control_frame(work, qc, frame, buf + p, cap - p);
        if (n > 0u)
        {
            p += n;
            qc->control_due &= ~frame;
            has->control |= frame;
        }
    }
    for (embed_word i = 0; i < PROTOCORE_QUIC_MAX_STREAMS; i++)
    {
        if (qc->streams[i].id != 0xFFFFFFFFFFFFFFFFULL)
        {
            p += build_stream_frames(work, qc, i, buf + p, cap - p, has);
        }
    }
    return p;
}

// Build the frame payload for one encryption level into buf. Returns its length (0 = nothing to send). @p has gets what
// the peer must acknowledge, and loss recovery then keeps the packet.
static embed_word build_frames(const embed_u8 *work, QuicConnCtx *qc, int level, embed_u8 *buf, embed_word cap,
                               QuicPnContent *has)
{
    QuicPnSpace *s = &qc->space[level];
    embed_word p = 0;

    // During the close, the only frame that we send is the transport CONNECTION_CLOSE (RFC 9000 sec 10.2.3). It does
    // not elicit an ACK (@p has stays zero). Thus no PTO arms for it. QuicConnNs::send calls this for a single level
    // when a close waits in the queue. Thus it goes out exactly one time.
    if (qc->close_queued)
    {
        // Sec 10.2.3: the variant of the application goes in 1-RTT packets alone. At the other levels, the error is
        // APPLICATION_ERROR. Thus nothing of the application is in a packet that others can read.
        const embed_bool hide = (embed_bool)(qc->close_is_app && level != QUIC_ENC_APP);
        return QuicFrame.build_connection_close(work, buf, cap, (embed_bool)(qc->close_is_app && !hide),
                                                hide ? QUIC_ERR_APPLICATION : qc->close_error, qc->close_frame_type,
                                                EMBED_NULL, 0);
    }

    if (qc->path_out != qc->path_now)
    {
        return build_path_frames(work, qc, buf, cap); // sec 9: only probing frames go to another address
    }
    p += build_ack_frame(work, s, buf + p, cap - p); // ACK first, if we owe one
    if (level == QUIC_ENC_APP)
    {
        p += build_path_frames(work, qc, buf + p, cap - p);
    }
    if (!window_has_room(qc, level))
    {
        return p; // new data waits until an ACK or a timeout makes room
    }
    p += build_crypto_frame(work, qc, level, s, buf + p, cap - p, has);
    if (level == QUIC_ENC_APP)
    {
        p += build_app_frames(work, qc, buf + p, cap - p, has);
    }
    if (s->probe && (has->streams | has->control) == 0u)
    {
        p += QuicFrame.build_ping(work, buf + p, cap - p); // sec 6.2.4: a probe always needs an ACK
        has->control |= CTL_BARE;
    }
    return p;
}

// Long-header packet type for an encryption level.
static embed_u8 level_lp_type(int level)
{
    return level == QUIC_ENC_INITIAL ? QUIC_LP_INITIAL : QUIC_LP_HANDSHAKE;
}

// Bytes a protected packet needs on top of its payload: AEAD tag + packet number, plus the header.
static embed_word packet_overhead(const QuicConnCtx *qc, embed_bool is_long, embed_u8 pn_len)
{
    embed_word overhead = (embed_word)IDEMIP_AEAD_TAG_LEN + pn_len;
    if (is_long)
    {
        // type(1) + version(4) + dcid_len(1) + dcid + scid_len(1) + scid, then the Initial token
        // varint and the Length varint (bounded generously - both are far smaller in practice).
        overhead += 7u + qc->dcid_len + qc->scid_len + 1u + 4u;
    }
    else
    {
        overhead += 1u + qc->dcid_len; // short header: first byte + DCID, no length on the wire
    }
    return overhead;
}

// Obey the limit of the write key (RFC 9001 sec 6.6). An update needs an ACK of a packet of this phase (sec 6.1), and
// the end of the keys of the last phase. A connection that cannot update closes. FALSE: the key can seal no more
// packets.
static embed_bool phase_seals(QuicConnCtx *qc)
{
    const QuicPnSpace *const s = &qc->space[QUIC_ENC_APP];
    const embed_u64 sealed = s->next_pn - qc->phase_tx_pn;
    // Explicit cast: a packet number has 62 bits
    if (sealed >= QUIC_KEY_PACKETS_UPDATE && !qc->phase_old && s->largest_acked >= (embed_i64)qc->phase_tx_pn)
    {
        phase_move(qc, QUIC_NO_PACKET);
        return EMBED_TRUE;
    }
    if (sealed >= QUIC_KEY_PACKETS_CLOSE)
    {
        quic_conn_close_transport(qc, PROTOCORE_QUIC_ERR_AEAD_LIMIT);
    }
    return (embed_bool)(sealed < QUIC_KEY_PACKETS_MAX);
}

// The octets of the handshake flight that did not go out at @p level.
static embed_word flight_left(const embed_u8 *work, const QuicConnCtx *qc, int level)
{
    embed_word flen = 0u;
    if (qc->space[level].discarded || !window_has_room(qc, level))
    {
        return 0u;
    }
    QuicTlsServerV.flight_args.qt = &qc->tls;
    QuicTlsServerV.flight_args.level = level;
    QuicTlsServerV.flight_args.len = &flen;
    QuicTlsServer.flight(work);
    const embed_u64 out = qc->space[level].crypto_tx_off;
    return out < flen ? flen - (embed_word)out : 0u; // explicit cast: the flight bounds the offset
}

// Build one protected packet for a level into out; returns its length (0 = nothing to send). PADDING frames give the
// packet
// @p fill octets or more. The caller has room for them.
static embed_word build_packet(const embed_u8 *work, QuicConnCtx *qc, int level, embed_u8 *out, embed_word cap,
                               embed_word fill)
{
    QuicPnSpace *s = &qc->space[level];
    if (s->discarded)
    {
        return 0;
    }
    QuicPacketKeys *const keys = seal_keys(qc, level);
    if (!keys)
    {
        return 0;
    }

    embed_u64 pn = s->next_pn;
    embed_u8 quic_packet_u8 = QuicPacket.pn_length(work, pn, s->largest_acked);
    embed_u8 pn_len = quic_packet_u8;
    embed_bool is_long = (level != QUIC_ENC_APP);

    // Reserve the frame room BEFORE the payload fills. As it writes, build_frames() moves the send offsets of the
    // connection forward. These are crypto_tx_off, and the tx_off / tx_sent of each stream. The header, packet number
    // and AEAD tag come after. The code cannot then reject a payload that does not fit. The offsets already count those
    // bytes as sent, and they never go out.
    //
    // That is silent data loss. The packet needs header + pn + 16-byte tag on top of the payload. Thus build_frames
    // must not get the whole PROTOCORE_QUIC_MAX_DATAGRAM scratch. If it does, a stream with ~1326+ bytes pending, or a
    // Handshake CRYPTO flight with a large certificate, gives a payload that does not fit. Bound the payload.
    embed_word overhead = packet_overhead(qc, is_long, pn_len);
    if (cap <= overhead)
    {
        return 0;
    }
    embed_word budget = cap - overhead;

    embed_u8 frames[PROTOCORE_QUIC_MAX_DATAGRAM];
    // quic_conn_build() bounds the datagram at PROTOCORE_QUIC_MAX_DATAGRAM. Thus the budget is below the size of
    // frames. Leave room for the PADDING the header-protection minimum may need (RFC 9001 sec 5.4.2).
    if (budget < 4)
    {
        return 0;
    }
    budget -= 4;
    QuicPnContent has = {.streams = 0u, .control = 0u};
    embed_word frame_len = build_frames(work, qc, level, frames, budget, &has);
    if (frame_len == 0)
    {
        return 0;
    }

    // Header protection samples 16 bytes at (packet number + 4). Thus the packet number and payload
    // together must be at least 4 bytes (RFC 9001 sec 5.4.2). Pad tiny packets (e.g. a lone
    // HANDSHAKE_DONE or ACK) with PADDING frames (zero bytes) to reach that minimum.
    if ((embed_word)pn_len + frame_len < 4)
    {
        embed_word pad = 4 - pn_len - frame_len;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = frames + frame_len, .val = 0, .bytes = pad);
        frame_len += pad;
    }

    // The smallest header of this packet. The overhead of a long header counts four octets for a Length field that has
    // two at least. It counts the token also, and only an Initial packet has one. A short header has its exact size.
    const embed_word less = is_long ? 2u + (level == QUIC_ENC_INITIAL ? 0u : 1u) : 0u;
    const embed_word least = overhead - less;
    if (fill > least + frame_len)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = frames + frame_len, .val = 0, .bytes = fill - least - frame_len);
        frame_len = fill - least;
    }

    embed_word p = 0;
    if (is_long)
    {
        // Invariant header fields, then the type-specific token (Initial only) + Length + PN.
        embed_word quic_packet_n = QuicPacket.build_long_header(work, out, cap, level_lp_type(level), QUIC_VERSION_1,
                                                                qc->dcid, qc->dcid_len, qc->scid, qc->scid_len, pn_len);
        p = quic_packet_n;
        if (level == QUIC_ENC_INITIAL)
        {
            embed_word quic_varint_n = QuicVarint.encode(work, out + p, cap - p, 0);
            p += quic_varint_n; // empty token
        }
        embed_u64 length = (embed_u64)pn_len + frame_len + IDEMIP_AEAD_TAG_LEN;
        embed_word quic_varint_n = QuicVarint.encode(work, out + p, cap - p, length);
        p += quic_varint_n;
    }
    else
    {
        // Short header: 0x40 fixed bit | the Key Phase bit | pn_len-1; then the peer's DCID (no length on the wire).
        out[0] = (embed_u8)(0x40u | ((embed_u32)qc->tls.key_phase << 2) | (pn_len - 1u)); // explicit cast: 7 bits
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1, .src = qc->dcid, .bytes = qc->dcid_len);
        p = 1 + qc->dcid_len;
    }

    embed_word pn_offset = p;
    // The budget at the start keeps the header, the packet number, the payload and the tag within cap. Thus no write
    // here passes it, and the protection of the packet has its room. Write the (unprotected) truncated packet number.
    for (embed_u8 i = 0; i < pn_len; i++)
    {
        out[pn_offset + i] = (embed_u8)(pn >> (8 * (pn_len - 1 - i)));
    }
    p += pn_len;

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + p, .src = frames, .bytes = frame_len);

    embed_word quic_crypto_n =
        QuicCrypto.packet_protect(work, out, cap, pn_offset, pn_len, pn, frame_len, keys, is_long);
    embed_word total = quic_crypto_n;
    if ((has.streams | has.control) != 0u)
    {
        // Explicit cast: a packet is smaller than a datagram
        const QuicPnSent packet = {.pn = pn, .has = has, .at_ms = qc->now_ms, .size = (embed_u32)total};
        pn_sent(&s->tx, &packet);
        s->sent_ms = qc->now_ms;
        s->probe = EMBED_FALSE;
        // Sec 10.1: the first packet that needs an ACK starts the idle time again
        qc->idle_ms = qc->idle_sent ? qc->idle_ms : qc->now_ms;
        qc->idle_sent = EMBED_TRUE;
    }
    s->last_ms = qc->now_ms;
    s->next_pn++;
    return total;
}

// The octets that can go to the path @p at in one datagram of @p cap octets. Sec 8.1 and sec 9.3.1: an address that the
// client did not prove gets three times the octets that came from it.
static embed_word path_room(const QuicConnCtx *qc, embed_u8 at, embed_word cap)
{
    const QuicPath *const path = &qc->path[at];
    if (path->proven)
    {
        return cap;
    }
    const embed_u64 budget = 3u * path->came;
    const embed_u64 left = budget > path->went ? budget - path->went : 0u;
    return left < cap ? (embed_word)left : cap; // explicit cast: the value is below cap
}

// Build the 1-RTT packet of a path test on the path @p at, which is not the path in use. Sec 8.2.1 and sec 8.2.2: the
// datagram has 1200 octets, where the limit of the path lets it.
static embed_word path_packet(const embed_u8 *work, QuicConnCtx *qc, embed_u8 at, embed_u8 *out, embed_word cap)
{
    const embed_word room = path_room(qc, at, cap);
    const embed_word fill = room < PROTOCORE_QUIC_INITIAL_MIN ? room : PROTOCORE_QUIC_INITIAL_MIN;
    qc->path_out = at;
    return build_packet(work, qc, QUIC_ENC_APP, out, room, fill);
}

// Count a datagram that goes to the path of the last packet. A question in it knows if the datagram was large.
static void path_sent(QuicConnCtx *qc, embed_u8 asks, embed_word len)
{
    QuicPath *const path = &qc->path[qc->path_out];
    path->went += len;
    if (path->asks != asks)
    {
        path->asked[asks].whole = (embed_bool)(len >= PROTOCORE_QUIC_INITIAL_MIN);
    }
}

static embed_word quic_conn_build(const embed_u8 *work, QuicConnCtx *qc, embed_u8 *out, embed_word cap)
{
    qc->now_ms = QuicConnV.timeout_args.now_ms;
    qc->path_out = qc->path_now;
    if (qc->closed && !(qc->close_queued && !qc->close_sent))
    {
        return 0; // sec 10.2: after a close, only our own CONNECTION_CLOSE can go out
    }
    // Anti-amplification (RFC 9000 sec 8.1): before the address of the client is valid, send nothing after we put 3x
    // the received bytes on the wire. Check this BEFORE the packet build. Thus a blocked send never moves the
    // packet-number / CRYPTO / stream state forward. A build and then a discard puts the flight out of sync. The rest
    // of the budget bounds the datagram.
    if (cap > PROTOCORE_QUIC_MAX_DATAGRAM)
    {
        cap = PROTOCORE_QUIC_MAX_DATAGRAM;
    }
    // Sec 18.2: the client takes no datagram above its max_udp_payload_size, which is 1200 or more.
    if (qc->tls.have_peer && cap > qc->tls.peer.max_udp_payload_size)
    {
        cap = (embed_word)qc->tls.peer.max_udp_payload_size; // explicit cast: the value is below cap
    }
    if (qc->established && !phase_seals(qc))
    {
        return 0;
    }
    // The packets of the path tests go first, one datagram to each address. A close has no such packet.
    for (embed_u8 i = 0u; qc->established && !qc->close_queued && i < QUIC_PATHS; i++)
    {
        const embed_u8 asks = qc->path[i].asks;
        const embed_word n = i != qc->path_now && path_speaks(qc, i) ? path_packet(work, qc, i, out, cap) : 0u;
        if (n != 0u)
        {
            path_sent(qc, asks, n);
            return n;
        }
    }
    qc->path_out = qc->path_now;
    cap = path_room(qc, qc->path_now, cap);
    if (cap == 0u)
    {
        return 0;
    }

    // Sec 10.2.3: before the end of the handshake, the server does not know which keys the client has. Thus the close
    // is in one packet of each level. After it, the close goes in a 1-RTT packet alone. An endpoint in a close sends no
    // other frame.
    if (qc->close_queued)
    {
        embed_word closing = 0u;
        for (int level = qc->established ? QUIC_ENC_APP : QUIC_ENC_INITIAL; level <= QUIC_ENC_APP; level++)
        {
            closing += build_packet(work, qc, level, out + closing, cap - closing, 0u);
        }
        if (closing != 0u)
        {
            qc->close_sent = EMBED_TRUE;
            qc->closed = EMBED_TRUE;
            path_sent(qc, qc->path[qc->path_out].asks, closing);
        }
        return closing;
    }

    embed_word dg = 0;
    // Sec 14.1: a datagram with an Initial packet that needs an ACK has 1200 octets or more. A Handshake packet behind
    // it takes the PADDING. Where none follows, or where it has no room, the Initial packet takes it. A datagram of a
    // path test has that size also, and its 1-RTT packet takes the PADDING.
    const embed_word initial = flight_left(work, qc, QUIC_ENC_INITIAL);
    const embed_bool speaks = (embed_bool)(qc->established && path_speaks(qc, qc->path_now));
    const embed_u8 asks = qc->path[qc->path_now].asks;
    const embed_word least = cap < PROTOCORE_QUIC_INITIAL_MIN ? cap : PROTOCORE_QUIC_INITIAL_MIN;
    const embed_word small = initial != 0u || speaks ? least : 0u;
    const embed_bool follows =
        (embed_bool)(flight_left(work, qc, QUIC_ENC_HANDSHAKE) != 0u &&
                     initial + QUIC_PACKET_ROOM < cap - (cap < QUIC_PACKET_ROOM ? cap : QUIC_PACKET_ROOM));
    // Coalesce Initial, then Handshake, then 1-RTT into one datagram.
    for (int level = QUIC_ENC_INITIAL; level <= QUIC_ENC_APP; level++)
    {
        const embed_word fill =
            small > dg && (speaks ? level == QUIC_ENC_APP
                                  : (level == QUIC_ENC_HANDSHAKE || (level == QUIC_ENC_INITIAL && !follows)))
                ? small - dg
                : 0u;
        embed_word n = build_packet(work, qc, level, out + dg, cap - dg, fill);
        dg += n;
    }
    // RFC 9001 sec 4.9.2: the Handshake keys have no use after the end of the handshake. The ACK of the Finished
    // message of the client goes out first.
    if (qc->established && !qc->space[QUIC_ENC_HANDSHAKE].ack_eliciting_rx)
    {
        discard_space(qc, QUIC_ENC_HANDSHAKE);
    }
    if (dg == 0)
    {
        return 0;
    }
    path_sent(qc, asks, dg);
    return dg;
}

// True when the space has data in flight that needs an ACK, and its keys are still live.
static embed_bool space_outstanding(const QuicPnSpace *s)
{
    const QuicPnContent waits = pn_waiting(&s->tx);
    return (embed_bool)(!s->discarded && (waits.streams | waits.control) != 0u);
}

// The keys of the last phase end three Probe Timeouts after a packet with the new keys came (RFC 9001 sec 6.5). The
// next set of keys then takes their place, and the client can update again.
static void phase_timeout(QuicConnCtx *qc, embed_u32 now_ms)
{
    if (!qc->phase_old || qc->phase_rx_pn == QUIC_NO_PACKET)
    {
        return;
    }
    if (!qc->phase_armed)
    {
        qc->phase_armed = EMBED_TRUE;
        qc->phase_deadline_ms = now_ms + 3u * pto_base(qc);
        return;
    }
    if ((embed_i32)(now_ms - qc->phase_deadline_ms) < 0) // explicit cast: a wrap-safe compare
    {
        return;
    }
    QuicTlsServerV.keys_args.qt = &qc->tls;
    QuicTlsServer.key_next(quic_tls_work);
    qc->phase_old = EMBED_FALSE;
}

// Sec 10.1: the idle time of the connection is the smaller value of the two ends, and 0 is no value. It has three Probe
// Timeouts at least. TRUE: it passed.
static embed_bool idle_passed(QuicConnCtx *qc, embed_u32 now_ms)
{
    const embed_u64 ours = qc->tls.cfg.params.max_idle_timeout;
    const embed_u64 theirs = qc->tls.have_peer ? qc->tls.peer.max_idle_timeout : 0u;
    const embed_u64 least = 3u * (embed_u64)pto_period(qc, QUIC_ENC_APP);
    embed_u64 limit = theirs != 0u && (ours == 0u || theirs < ours) ? theirs : ours;
    qc->now_ms = now_ms;
    if (qc->idle_again)
    {
        qc->idle_again = EMBED_FALSE;
        qc->idle_ms = now_ms;
    }
    limit = limit < least && limit != 0u ? least : limit;
    return (embed_bool)(limit != 0u && now_ms - qc->idle_ms >= limit);
}

// Look at the timers of loss recovery (RFC 9002 sec 6.1.2 and sec 6.2). A packet can count as lost by its age. Where no
// packet waits for that, a Probe Timeout sends a probe in each number space with packets in flight. It marks no packet
// as lost.
static void recovery_timeout(QuicConnCtx *qc)
{
    static const QuicPnTaken NONE = {.count = 0u};
    embed_bool waits = EMBED_FALSE;
    embed_bool ends = EMBED_FALSE;
    for (int level = QUIC_ENC_INITIAL; level <= QUIC_ENC_APP; level++)
    {
        const QuicPnSpace *const s = &qc->space[level];
        if (s->loss_armed && (embed_i32)(qc->now_ms - s->loss_ms) >= 0) // explicit cast: a wrap-safe compare
        {
            find_losses(qc, level, &NONE, s->acked_any, s->acked_ms);
        }
        waits = (embed_bool)(((embed_u32)waits | (embed_u32)s->loss_armed) != 0u);
        // Sec 6.2.1: no Probe Timeout for the 1-RTT packets before the end of the handshake
        ends = (embed_bool)(ends || (space_outstanding(s) && (level != QUIC_ENC_APP || qc->established) &&
                                     qc->now_ms - s->sent_ms >= pto_period(qc, level)));
    }
    // Sec 6.2.2.1: a server that can send nothing to the address has no timer. A datagram of the client starts it
    // again.
    if (waits || !ends || path_room(qc, qc->path_now, PROTOCORE_QUIC_MAX_DATAGRAM) == 0u)
    {
        return;
    }
    qc->pto_count = (embed_u8)(qc->pto_count + (qc->pto_count < 8u ? 1u : 0u)); // explicit cast: 8 at most
    for (int level = QUIC_ENC_INITIAL; level <= QUIC_ENC_APP; level++)
    {
        QuicPnSpace *const s = &qc->space[level];
        if (space_outstanding(s) && (level != QUIC_ENC_APP || qc->established))
        {
            s->probe = EMBED_TRUE;
            s->sent_ms = qc->now_ms;
            probe_prepare(qc, level);
        }
    }
}

static void quic_conn_timeout(QuicConnCtx *qc, embed_u32 now_ms)
{
    QuicConnV.idle = (embed_bool)(!qc->closed && idle_passed(qc, now_ms));
    QuicConnV.pto_ms = pto_base(qc);
    if (qc->closed)
    {
        return;
    }
    phase_timeout(qc, now_ms);
    path_timeout(qc, now_ms);
    recovery_timeout(qc);
}

// The bytes that the buffer of the stream takes now. With no packet of the stream in flight, the peer has each byte
// that went out: a loss sets tx_sent back to zero. Thus those bytes leave the buffer.
static embed_word stream_room(const QuicConnCtx *qc, QuicStream *st)
{
    const embed_u32 bit = 1u << (st - qc->streams);
    if (st->tx_sent > 0u && (pn_waiting(&qc->space[QUIC_ENC_APP].tx).streams & bit) == 0u)
    {
        st->tx_base += st->tx_sent;
        st->tx_have -= st->tx_sent;
        if (st->tx_have > 0u)
        {
            EMBED_CALL(memor.move_down, MemoriaCfg, .dst = st->tx, .src = st->tx + st->tx_sent, .bytes = st->tx_have);
        }
        st->tx_sent = 0u;
    }
    return PROTOCORE_QUIC_STREAM_TX - st->tx_have;
}

static embed_word quic_conn_stream_put(QuicConnCtx *qc, embed_u64 stream_id, const embed_u8 *data, embed_word len,
                                       embed_bool fin)
{
    if ((stream_id & 3u) == STREAM_CLIENT_BIDI && window_ended(&qc->bidi, stream_id >> 2))
    {
        return 0; // the client ended the stream, and the entry is free
    }
    QuicStream *st = stream_get(qc, stream_id, EMBED_TRUE);
    if (st && (stream_id & 3u) == STREAM_SERVER_UNI && (stream_id >> 2) >= qc->ours_opened)
    {
        qc->ours_opened = (stream_id >> 2) + 1u;
    }
    if (!st || st->tx_fin || st->tx_reset)
    {
        return 0;
    }
    embed_word room = stream_room(qc, st);
    embed_word take = len < room ? len : room;
    if (take > 0u) // a FIN alone has no data
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = st->tx + st->tx_have, .src = data, .bytes = take);
    }
    st->tx_have += take;
    if (fin && take == len)
    {
        st->tx_fin = EMBED_TRUE;
    }
    return take;
}

static void quic_conn_close_transport(QuicConnCtx *qc, embed_u64 error_code)
{
    queue_close(qc, error_code, 0, EMBED_FALSE);
}

static void quic_conn_close_application(QuicConnCtx *qc, embed_u64 error_code)
{
    queue_close(qc, error_code, 0, EMBED_TRUE);
}

static embed_bool quic_conn_done(const QuicConnCtx *qc)
{
    return qc->tls.state == QTLS_DONE;
}

static embed_bool quic_conn_gone(const QuicConnCtx *qc)
{
    return qc->closed || qc->draining;
}

// --- the entries -----------------------------------------------------------

// The bound context span, as the connection of this file. Every entry starts here. Thus no entry reads the bind two
// times, and no entry carries the span as a parameter.
static QuicConnCtx *qc_bound(embed_u8 *work)
{
    return work ? QUIC_CTX(work) : EMBED_NULL;
}

void protocore_quic_conn_init(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc || !QuicConnV.bind.b || !QuicConnV.init_args.cfg || !QuicConnV.init_args.peer || !QuicConnV.init_args.draw)
    {
        return;
    }
    qc->b = QuicConnV.bind.b; // survives the wipe inside quic_conn_open
    quic_conn_open(work, qc, QuicConnV.init_args.cfg, QuicConnV.init_args.odcid, QuicConnV.init_args.odcid_len,
                   QuicConnV.init_args.peer_scid, QuicConnV.init_args.peer_scid_len, QuicConnV.init_args.our_scid,
                   QuicConnV.init_args.our_scid_len, &QuicConnV.cb);
    QuicConnV.ok = !qc->closed;
}

void protocore_quic_conn_callbacks(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    qc->cb = QuicConnV.cb;
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_recv(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc || !QuicConnV.recv_args.datagram || !QuicConnV.recv_args.peer)
    {
        return;
    }
    QuicConnV.ok = quic_conn_take(qc, QuicConnV.recv_args.peer, QuicConnV.recv_args.datagram, QuicConnV.recv_args.len);
}

void protocore_quic_conn_send(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    QuicConnV.n = 0;
    if (!qc || !QuicConnV.send_args.out)
    {
        return;
    }
    QuicConnV.n = quic_conn_build(work, qc, QuicConnV.send_args.out, QuicConnV.send_args.cap);
    QuicConnV.peer = &qc->path[qc->path_out].peer;
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_on_timeout(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    quic_conn_timeout(qc, QuicConnV.timeout_args.now_ms);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_stream_send(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    QuicConnV.n = 0;
    if (!qc)
    {
        return;
    }
    QuicConnV.n = quic_conn_stream_put(qc, QuicConnV.stream_send_args.stream_id, QuicConnV.stream_send_args.data,
                                       QuicConnV.stream_send_args.len, QuicConnV.stream_send_args.fin);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_stream_room(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    QuicConnV.n = 0;
    QuicStream *const st = qc ? stream_get(qc, QuicConnV.stream_send_args.stream_id, EMBED_FALSE) : EMBED_NULL;
    if (!st || st->tx_fin || st->tx_reset || quic_conn_gone(qc))
    {
        return;
    }
    QuicConnV.n = stream_room(qc, st);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_stream_reset(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    QuicStream *const st = qc ? stream_get(qc, QuicConnV.stream_stop_args.stream_id, EMBED_FALSE) : EMBED_NULL;
    if (!st || st->tx_fin)
    {
        return;
    }
    reset_stream(qc, st, QuicConnV.stream_stop_args.error_code);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_stream_stop(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    QuicStream *const st = stream_get(qc, QuicConnV.stream_stop_args.stream_id, EMBED_FALSE);
    if (!st)
    {
        return;
    }
    st->stop = EMBED_TRUE;
    st->stop_error = QuicConnV.stream_stop_args.error_code;
    QuicConnV.ok = EMBED_TRUE;
}

// A datagram names its connection by DCID. A long header carries the id that we chose (scid), or the one that the
// client first used (odcid). A short header carries only the first one. The ids belong to the context. Thus this file
// asks for the match, and does not read the ids.
void protocore_quic_conn_owns(embed_u8 *work)
{
    const QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    const embed_u8 *dcid = QuicConnV.owns_args.dcid;
    const embed_u8 len = QuicConnV.owns_args.dcid_len;
    if (!qc || !dcid)
    {
        return;
    }
    if (len == qc->scid_len && protocore_octets_eq(dcid, qc->scid, len))
    {
        QuicConnV.ok = EMBED_TRUE;
        return;
    }
    if (len == qc->odcid_len && protocore_octets_eq(dcid, qc->odcid, len))
    {
        QuicConnV.ok = EMBED_TRUE;
    }
}

void protocore_quic_conn_close(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    quic_conn_close_transport(qc, QuicConnV.close_args.error_code);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_close_app(embed_u8 *work)
{
    QuicConnCtx *qc = qc_bound(work);
    QuicConnV.ok = EMBED_FALSE;
    if (!qc)
    {
        return;
    }
    quic_conn_close_application(qc, QuicConnV.close_args.error_code);
    QuicConnV.ok = EMBED_TRUE;
}

void protocore_quic_conn_is_established(embed_u8 *work)
{
    const QuicConnCtx *qc = qc_bound(work);
    QuicConnV.established = EMBED_FALSE;
    QuicConnV.ok = (qc != EMBED_NULL);
    if (qc)
    {
        QuicConnV.established = quic_conn_done(qc);
    }
}

void protocore_quic_conn_is_closed(embed_u8 *work)
{
    const QuicConnCtx *qc = qc_bound(work);
    QuicConnV.closed = EMBED_TRUE; // an unbound connection answers nothing, as a closed one does
    QuicConnV.ok = (qc != EMBED_NULL);
    if (qc)
    {
        QuicConnV.closed = quic_conn_gone(qc);
    }
}

/** @brief The operands and the outcome. */
QuicConnVars QuicConnV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_ENABLE_HTTP3
