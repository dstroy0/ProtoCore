// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dtls_conn.c
 * @brief DTLS 1.3 server handshake state machine (RFC 9147 §5-6). See dtls_conn.h.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DTLS

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h"
#include "server/core/worker/worker.h" // mmgr_buf_zero
#include "src/common.h"                // span.eq: the compare in constant time

#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/tls/tls13_rpk/tls13_rpk.h" // the RFC 7250 RawPublicKey Certificate
#include "server/clock/clock.h"   // protocore_millis() stamps / checks the HelloRetryRequest cookie freshness
#include "shared/octets/octets.h" // the compare of a record number
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"

EMBED_BEGIN_DECLS

// TLS alert codes used here (RFC 8446 §6).
static const embed_u8 ALERT_UNEXPECTED_MESSAGE = 10;
static const embed_u8 ALERT_HANDSHAKE_FAILURE = 40;
static const embed_u8 ALERT_UNSUPPORTED_CERTIFICATE = 43;
static const embed_u8 ALERT_ILLEGAL_PARAMETER = 47;
static const embed_u8 ALERT_DECODE_ERROR = 50;
static const embed_u8 ALERT_DECRYPT_ERROR = 51;
static const embed_u8 ALERT_PROTOCOL_VERSION = 70;
static const embed_u8 ALERT_INTERNAL_ERROR = 80;
static const embed_u8 ALERT_USER_CANCELED = 90;
static const embed_u8 ALERT_UNSUPPORTED_EXTENSION = 110;
static const embed_u8 ALERT_LEVEL_FATAL = 2;

// RFC 9147 sec 6.1: epoch 3 has the first application keys, and each KeyUpdate starts the next epoch. Sec 8: a sender
// does not go past 2^48-1.
#define DTLS_EPOCH_APP 3u
#define DTLS_EPOCH_MAX 0xFFFFFFFFFFFFULL

// The copy of a flight that has smaller records, when no copy before it got an answer (sec 4.4).
// A default that is not larger than the floor has no such copy.
#define DTLS_COPY_SMALLER (PROTOCORE_DTLS_PMTU_DEFAULT > PROTOCORE_DTLS_PMTU_FLOOR ? 3u : 0u)

// The bytes of a message in one record, on a path with datagrams of that size
#define DTLS_FRAGMENT_ROOM(pmtu_) ((pmtu_) - PROTOCORE_DTLS_REC_OVERHEAD_MAX - PROTOCORE_DTLS_HS_HDR_LEN)
EMBED_STATIC_ASSERT(DTLS_COPY_SMALLER == 0u ||
                        PROTOCORE_DTLS_FLIGHT_CAP / DTLS_FRAGMENT_ROOM(PROTOCORE_DTLS_PMTU_FLOOR) +
                                PROTOCORE_DTLS_FLIGHT_CAP / DTLS_FRAGMENT_ROOM(PROTOCORE_DTLS_PMTU_DEFAULT) + 5u <=
                            PROTOCORE_DTLS_FLIGHT_MSGS,
                    "the table has room for the smaller records of each flight");

// Each message of the server flight but the Certificate has this bound. Thus the bodies of a flight always have room.
#define DTLS_SMALL_MSG_CAP 128u
EMBED_STATIC_ASSERT(PROTOCORE_DTLS_FLIGHT_CAP >= PROTOCORE_DTLS_CONN_MSG_CAP + 4u * DTLS_SMALL_MSG_CAP,
                    "PROTOCORE_DTLS_FLIGHT_CAP must cover each message of the server flight");

// What greet works out of: the cookie, the ClientHello with its TLS header, and the message that answers it
typedef struct
{
    DtlsCookieWork cookie;
    embed_u8 msg[PROTOCORE_DTLS_CONN_MSG_CAP + PROTOCORE_DTLS_HS_HDR_LEN];
    embed_u8 answer[256u + PROTOCORE_DTLS_COOKIE_MAX];
} DtlsGreetWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(DtlsGreetWork) + PROTOCORE_CELL_COST <= PROTOCORE_SECURE_WORK_DTLS,
                    "PROTOCORE_SECURE_WORK_DTLS must cover the cookie exchange");

// Sec 4.5.3, with sec 5.5 of RFC 8446: 2^23 records under one write key, and 2^36 records that fail under one read key.
// A KeyUpdate starts at one half of each limit.
#define DTLS_KEY_RECORDS_MAX 0x800000u
#define DTLS_KEY_FAILED_MAX 0x1000000000ULL

// HelloRetryRequest cookie freshness window: the client must echo the cookie in this many milliseconds after its
// creation (RFC 9147 §5.1). protocore_millis() supplies both timestamps.
static const embed_u64 DTLS_HRR_COOKIE_MAX_AGE_MS = 60000;

// The record-layer demux (RFC 9147 §4): a first byte 0b001xxxxx is a DTLSCiphertext unified header.
static embed_bool is_ciphertext(embed_u8 b0)
{
    return (b0 & 0xE0) == 0x20;
}

// On-wire length of a DTLSCiphertext record from its header, or 0 when the walk of the datagram ends here. Thus the
// code can walk a datagram with more than one record. A connection ID has no length prefix on the wire (RFC 9146).
static embed_word ciphertext_record_len(const DtlsConn *c, const embed_u8 *rec, embed_word avail)
{
    const embed_u8 b0 = rec[0]; // the walk of the datagram stops at its end. Thus one octet is there
    embed_word off = 1u;
    if ((b0 & 0x10u) != 0u) // C bit: a connection ID is there
    {
        // RFC 9147 sec 4: "If the second or later record has a connection ID which does not correspond to the same
        // association used for previous records, the rest of the datagram MUST be discarded."
        if (!c->cid_negotiated || off + c->local_cid_len > avail ||
            !protocore_octets_eq(rec + off, c->local_cid, c->local_cid_len))
        {
            return 0u;
        }
        off += c->local_cid_len;
    }
    off += (b0 & 0x08u) != 0u ? 2u : 1u; // S bit: 16- vs 8-bit sequence number
    if ((b0 & 0x04u) != 0u)              // L bit: explicit length present
    {
        if (off + 2u > avail)
        {
            return 0u;
        }
        const embed_word enc = ((embed_word)rec[off] << 8) | rec[off + 1u];
        off += 2u + enc;
        return off > avail ? 0u : off;
    }
    return avail; // no length -> record runs to the end of the datagram
}

static int fail(DtlsConn *c, embed_u8 alert)
{
    c->state = DTLS_CONN_STATE_FAILED;
    c->alert = alert;
    c->alert_due = (embed_bool)(alert != 0u);
    return -1;
}

// The Transcript-Hash runs under the hash of the suite (RFC 8446 sec 4.4.1). Thus it goes through the key schedule that
// bound it, and does not name one here. The call names its schedule first, and that tells the entry which hash it is.

// Start a Transcript-Hash in @p ctx.
static void transcript_start(DtlsConn *c, embed_u8 *ctx)
{
    Tls13KsV.bind.ks = &c->ks;
    Tls13Ks.transcript_init(ctx);
}

// Fold @p len bytes of @p data into the transcript in @p ctx.
static void transcript_add(DtlsConn *c, embed_u8 *ctx, const embed_u8 *data, embed_word len)
{
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.transcript_args.data = data;
    Tls13KsV.transcript_args.len = len;
    Tls13Ks.transcript_update(ctx);
}

// The hash of the current transcript so far (RFC 8446 intermediate hashes). The final step compresses the padded blocks
// into a copy of the state. Thus the context does not change, and continues to take messages.
static void snapshot(DtlsConn *c, embed_u8 *ctx, embed_u8 *out)
{
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.transcript_args.out = out;
    Tls13Ks.transcript_peek(ctx);
}

// The alert for a fragment that the reassembly refused. RFC 9147 sec 5.5: "Receivers MAY check that retransmitted bytes
// are identical and SHOULD abort the handshake with an "illegal_parameter" alert if the value of a byte changes."
static embed_u8 reasm_alert(int refusal)
{
    return refusal == PROTOCORE_DTLS_REASM_CHANGED ? ALERT_ILLEGAL_PARAMETER : ALERT_DECODE_ERROR;
}

// Begin a new outbound flight (RFC 9147 §5.8): drop the one before it, and what its records had.
static void flight_reset(DtlsConn *c)
{
    c->flight_count = 0u;
    c->flight_len = 0u;
    c->flight_next = 0u;
    c->flight_burst = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = c->flight_log0, .bytes = EMBED_SIZEOF(c->flight_log0), .val = 0);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = c->flight_log2, .bytes = EMBED_SIZEOF(c->flight_log2), .val = 0);
}

// Sec 4.3: the bytes of a message that one record can have on a path with datagrams of @p pmtu bytes. A path too small
// for any of them has 0.
static embed_word fragment_room(embed_word pmtu)
{
    const embed_word around = PROTOCORE_DTLS_REC_OVERHEAD_MAX + PROTOCORE_DTLS_HS_HDR_LEN;
    return pmtu > around ? pmtu - around : 0u;
}

// The fragments of @p len bytes with @p room bytes in each.
static embed_word fragment_count(embed_word len, embed_word room)
{
    return (len + room - 1u) / room;
}

// Put one TLS handshake message (4-byte TLS header and body) behind the flight. The message_seq comes from the counter.
// The epoch @p epoch is 0 (DTLSPlaintext) or 2 (DTLSCiphertext). The entry flight_put makes the records. Thus each copy
// of a fragment has a record number of its own.
static embed_bool flight_add(DtlsConn *c, embed_u8 epoch, const embed_u8 *tls_msg, embed_word tls_len)
{
    // A builder gives the length zero when its message does not fit, for example a long certificate. This test is for
    // each builder. No message of a flight has an empty body.
    const embed_word room = fragment_room(c->pmtu);
    if (tls_len <= 4u || room == 0u)
    {
        return EMBED_FALSE;
    }
    const embed_word body = tls_len - 4u;
    const embed_word count = fragment_count(body, room);
    if (c->flight_count + count > PROTOCORE_DTLS_FLIGHT_MSGS)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->flight_buf + c->flight_len, .src = tls_msg + 4, .bytes = body);
    for (embed_word piece = 0u; piece < count; piece++)
    {
        const embed_word skip = piece * room;
        const embed_word left = body - skip;
        c->flight_parts[c->flight_count++] = (DtlsFlightPart){
            .at = (embed_u16)(c->flight_len + skip), // explicit casts: PROTOCORE_DTLS_FLIGHT_CAP bounds each of these
            .len = (embed_u16)(left < room ? left : room),
            .offset = (embed_u16)skip,
            .whole = (embed_u16)body,
            .msg_seq = c->tx_msg_seq,
            .msg_type = tls_msg[0],
            .epoch = epoch,
            .acked = EMBED_FALSE,
        };
    }
    c->flight_len = (embed_u16)(c->flight_len + body); // explicit cast: DTLS_SMALL_MSG_CAP bounds the sum
    c->tx_msg_seq++;
    return EMBED_TRUE;
}

// Start one send of the flight at the fragment @p from. RFC 9147 sec 5.8.3: "DTLS stacks SHOULD NOT send more than 10
// records in a single transmission."
static void flight_send(DtlsConn *c, embed_u8 from)
{
    c->flight_next = from < c->flight_count ? from : 0u;
    c->flight_burst = 0u;
}

// The entry of the log for the record @p seq of the epoch @p epoch.
static DtlsFlightSent *flight_entry(DtlsConn *c, embed_u64 epoch, embed_u64 seq)
{
    return epoch == 0u ? &c->flight_log0[seq % PROTOCORE_DTLS_FLIGHT_LOG0]
                       : &c->flight_log2[seq % PROTOCORE_DTLS_FLIGHT_LOG2];
}

// Protect one record of epoch 2, with the next number of that epoch. The result is its length, or 0 with no room.
static embed_word ep2_put(const embed_u8 *work, DtlsConn *c, embed_u8 type, const embed_u8 *body, embed_word len,
                          embed_u8 *out, embed_word out_cap)
{
    const embed_word rec =
        DtlsRecord.protect(work, &c->ep2_srv, c->tx_seq_ep2, type, body, len, out, out_cap,
                           c->cid_negotiated ? c->peer_cid : EMBED_NULL, c->cid_negotiated ? c->peer_cid_len : 0);
    c->tx_seq_ep2 += rec != 0u ? 1u : 0u;
    return rec;
}

// Write the next records of the send into one datagram, each with a NEW record number. RFC 9147 §5.8: a number used
// again repeats an AEAD nonce, and the replay window of the peer drops it. The result is the length of the datagram,
// and 0 when the send is at its end or when no record fits.
static embed_word flight_put(const embed_u8 *work, DtlsConn *c, embed_u8 *out, embed_word out_cap)
{
    embed_word used = 0u;
    while (c->flight_next < c->flight_count && c->flight_burst < PROTOCORE_DTLS_FLIGHT_RECORDS)
    {
        const DtlsFlightPart *const part = &c->flight_parts[c->flight_next];
        if (!part->acked) // sec 5.8.1: a send leaves out what the peer acknowledged
        {
            const embed_word frag =
                DtlsHandshake.frag_build(work, part->msg_type, part->msg_seq, part->whole, part->offset,
                                         c->flight_buf + part->at, part->len, c->msgbuf, EMBED_SIZEOF(c->msgbuf));
            const embed_u64 seq = part->epoch == 0u ? c->tx_seq_ep0 : c->tx_seq_ep2;
            const embed_word rec =
                part->epoch == 0u
                    ? DtlsRecord.plaintext_build(work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, seq, c->msgbuf, frag, out + used,
                                                 out_cap - used)
                    : ep2_put(work, c, PROTOCORE_DTLS_CT_HANDSHAKE, c->msgbuf, frag, out + used, out_cap - used);
            if (rec == 0u)
            {
                break; // the datagram has no room. The next one takes this record
            }
            *flight_entry(c, part->epoch, seq) = (DtlsFlightSent){.first = c->flight_next, .count = 1u};
            c->tx_seq_ep0 += part->epoch == 0u ? 1u : 0u;
            c->flight_burst++;
            used += rec;
        }
        c->flight_next++;
    }
    return used;
}

// Mark the fragments of the record @p number as acknowledged. A number that this flight did not use marks none.
static void flight_ack(DtlsConn *c, const DtlsRecordNumber *number)
{
    const embed_u64 next = number->epoch == 0u ? c->tx_seq_ep0 : c->tx_seq_ep2;
    const embed_u64 known = number->epoch == 0u ? PROTOCORE_DTLS_FLIGHT_LOG0 : PROTOCORE_DTLS_FLIGHT_LOG2;
    if ((number->epoch != 0u && number->epoch != 2u) || number->seq >= next || next - number->seq > known)
    {
        return;
    }
    const DtlsFlightSent sent = *flight_entry(c, number->epoch, number->seq);
    for (embed_word at = sent.first; at < (embed_word)sent.first + sent.count; at++)
    {
        c->flight_parts[at].acked = EMBED_TRUE;
    }
}

// The fragments that the peer did not acknowledge.
static embed_word flight_open(const DtlsConn *c)
{
    embed_word open = 0u;
    for (embed_u8 at = 0u; at < c->flight_count; at++)
    {
        open += c->flight_parts[at].acked ? 0u : 1u;
    }
    return open;
}

// Cut each fragment to what a path of PROTOCORE_DTLS_PMTU_FLOOR bytes takes. RFC 9147 sec 4.4: "If repeated
// retransmissions do not result in a response, and the PMTU is unknown, subsequent retransmissions SHOULD back off to a
// smaller record size, fragmenting the handshake message as appropriate." The walk goes from the last fragment to the
// first one. Thus no piece lands on a fragment that the walk did not read.
static void flight_cut(DtlsConn *c)
{
    const embed_word room = fragment_room(PROTOCORE_DTLS_PMTU_FLOOR);
    embed_word to = 0u;
    for (embed_u8 at = 0u; at < c->flight_count; at++)
    {
        to += fragment_count(c->flight_parts[at].len, room);
    }
    c->pmtu = PROTOCORE_DTLS_PMTU_FLOOR;
    const embed_u8 count = (embed_u8)to; // explicit cast: PROTOCORE_DTLS_FLIGHT_MSGS bounds it
    for (embed_u8 from = c->flight_count; from > 0u; from--)
    {
        const DtlsFlightPart part = c->flight_parts[from - 1u];
        const embed_word pieces = fragment_count(part.len, room);
        for (embed_word piece = pieces; piece > 0u; piece--)
        {
            const embed_word skip = (piece - 1u) * room;
            const embed_word left = part.len - skip;
            DtlsFlightPart *const cut = &c->flight_parts[--to];
            *cut = part;
            cut->at = (embed_u16)(part.at + skip); // explicit casts: each value is inside the flight
            cut->offset = (embed_u16)(part.offset + skip);
            cut->len = (embed_u16)(left < room ? left : room);
        }
        // The records that had this fragment have its pieces. A new position is never before the old one. Thus no entry
        // changes two times. The two logs are one after the other in the walk.
        for (embed_word at = 0u; at < PROTOCORE_DTLS_FLIGHT_LOG0 + PROTOCORE_DTLS_FLIGHT_LOG2; at++)
        {
            DtlsFlightSent *const sent = at < PROTOCORE_DTLS_FLIGHT_LOG0
                                             ? &c->flight_log0[at]
                                             : &c->flight_log2[at - PROTOCORE_DTLS_FLIGHT_LOG0];
            if (sent->count == 1u && sent->first == from - 1u)
            {
                *sent = (DtlsFlightSent){.first = (embed_u8)to, .count = (embed_u8)pieces}; // explicit casts: as above
            }
        }
    }
    c->flight_count = count;
    c->flight_next = 0u; // the old position names a different fragment now
}

// Start the timer for a flight or a message that needs an answer (RFC 9147 sec 5.8.2). The timer value of the exchange
// before this one stays. "After a long period of idleness, no less than 10 times the current timer value,
// implementations MAY reset the timer to the initial value."
static void flight_arm(DtlsConn *c)
{
    if ((Clock.ms - c->flight_sent_ms) / 10u >= c->pto_ms)
    {
        c->pto_ms = PROTOCORE_DTLS_PTO_INITIAL_MS;
    }
    c->awaiting_reply = EMBED_TRUE;
    c->retransmits = 0u;
    c->flight_sent_ms = Clock.ms;
    c->flight_first_ms = Clock.ms;
}

// The answer arrived: stop the timer. RFC 9147 sec 5.8.2: "Implementations SHOULD retain the current timer value until
// a message is transmitted and acknowledged without having to be retransmitted, at which time the value SHOULD be
// adjusted to 1.5 times the measured round trip time for that message."
static void flight_answered(DtlsConn *c)
{
    if (c->awaiting_reply && c->retransmits == 0u)
    {
        const embed_u32 measured = Clock.ms - c->flight_sent_ms + 1u; // the clock can be 1 ms behind the event
        c->pto_ms = measured > PROTOCORE_DTLS_PTO_MAX_MS / 3u * 2u ? PROTOCORE_DTLS_PTO_MAX_MS
                                                                   : measured + (measured + 1u) / 2u;
    }
    c->awaiting_reply = EMBED_FALSE;
}

// Count one more copy, double the timer and start it again (RFC 9147 sec 5.8.2). False after the last copy.
static embed_bool flight_again(DtlsConn *c)
{
    if (c->retransmits >= PROTOCORE_DTLS_MAX_RETRANSMITS)
    {
        return EMBED_FALSE;
    }
    c->retransmits++;
    c->pto_ms = c->pto_ms >= PROTOCORE_DTLS_PTO_MAX_MS / 2u ? PROTOCORE_DTLS_PTO_MAX_MS : c->pto_ms * 2u;
    c->flight_sent_ms = Clock.ms;
    return EMBED_TRUE;
}

// The hash of the first ClientHello, the cookie and the HelloRetryRequest have a fixed size. Thus their builders always
// have the room.
EMBED_STATIC_ASSERT(PROTOCORE_DTLS_CONN_MSG_CAP >= 256u + PROTOCORE_DTLS_COOKIE_MAX, "a HelloRetryRequest fits");
EMBED_STATIC_ASSERT(PROTOCORE_DTLS_COOKIE_MAX >= 1u + 8u + 2u + IDEMIP_SHA256_LEN + 1u + IDEMIP_SHA256_LEN,
                    "a cookie with its payload fits");
EMBED_STATIC_ASSERT(PROTOCORE_DTLS_CONN_MSG_CAP + PROTOCORE_DTLS_HS_HDR_LEN >= 4u + PROTOCORE_DTLS_CONN_REASM_CAP,
                    "the message buffer has room for a second copy of a ClientHello");

// Build a HelloRetryRequest (RFC 9147 §5.1, RFC 8446 §4.1.4) in @p out. It has the cookie, and asks for an X25519 share
// when @p share_wanted is true. The result is its length.
static embed_word retry_build(const embed_u8 *work, const embed_u8 *cookie, embed_word cookie_len,
                              embed_bool share_wanted, embed_u8 *out)
{
    Tls13MsgV.build_hello_retry_request_args.out = out;
    Tls13MsgV.build_hello_retry_request_args.cap = PROTOCORE_DTLS_CONN_MSG_CAP;
    Tls13MsgV.build_hello_retry_request_args.session_id = EMBED_NULL; // sec 5: the server does not echo it
    Tls13MsgV.build_hello_retry_request_args.session_id_len = 0u;
    Tls13MsgV.build_hello_retry_request_args.selected_group = share_wanted ? TLS_GROUP_X25519 : 0u;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = cookie;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = cookie_len;
    Tls13MsgV.build_hello_retry_request_args.dtls = EMBED_TRUE;
    Tls13Msg.build_hello_retry_request(work);
    return Tls13MsgV.n;
}

// Read a whole ClientHello and check its cookie. A refusal leaves its alert in @p alert and gives DTLS_HELLO_ANSWERED,
// because the alert is the whole answer. A ClientHello with no cookie gives DTLS_HELLO_PART, and it needs a
// HelloRetryRequest. After DTLS_HELLO_PROVEN, the payload of the cookie is in @p room.
static DtlsHello hello_read(const embed_u8 *work, DtlsCookieWork *room, const DtlsServerGreetArgs *peer,
                            const embed_u8 *msg, embed_word msg_len, embed_u16 msg_seq, Tls13ClientHello *ch,
                            embed_u8 *alert)
{
    Tls13MsgV.parse_client_hello_args.msg = msg;
    Tls13MsgV.parse_client_hello_args.len = msg_len;
    Tls13MsgV.parse_client_hello_args.out = ch;
    Tls13MsgV.parse_client_hello_args.dtls = EMBED_TRUE;
    Tls13Msg.parse_client_hello(work);
    if (!Tls13MsgV.ok)
    {
        *alert = Tls13MsgV.alert;
        return DTLS_HELLO_ANSWERED;
    }
    if (!ch->offers_tls13)
    {
        *alert = ALERT_PROTOCOL_VERSION;
        return DTLS_HELLO_ANSWERED;
    }
    // RFC 9001 sec 8.2: the parameters of QUIC have no place in a handshake for another protocol
    if (ch->quic_tp != EMBED_NULL)
    {
        *alert = ALERT_UNSUPPORTED_EXTENSION;
        return DTLS_HELLO_ANSWERED;
    }
    // RFC 8446 sec 4.1.3: the suite named in the ServerHello is one the client offered.
    if (!ch->offers_ed25519 || !ch->offers_x25519 || !ch->offers_aes128gcm_sha256)
    {
        *alert = ALERT_HANDSHAKE_FAILURE;
        return DTLS_HELLO_ANSWERED;
    }
    if (ch->cookie == EMBED_NULL && msg_seq == 0u)
    {
        return DTLS_HELLO_PART;
    }
    // RFC 9147 sec 5.1: "If a server receives a ClientHello with an invalid cookie, it MUST terminate the handshake
    // with an "illegal_parameter" alert." The second ClientHello must have one.
    embed_word payload_len = 0u;
    if (ch->cookie == EMBED_NULL ||
        !DtlsHandshake.cookie_verify(work, room->mac, peer->cookie_key, Clock.ms, DTLS_HRR_COOKIE_MAX_AGE_MS,
                                     peer->peer_addr, peer->peer_addr_len, ch->cookie, ch->cookie_len, room->payload,
                                     EMBED_SIZEOF(room->payload), &payload_len) ||
        payload_len != EMBED_SIZEOF(room->payload))
    {
        *alert = ALERT_ILLEGAL_PARAMETER;
        return DTLS_HELLO_ANSWERED;
    }
    if (!ch->has_key_share)
    {
        *alert = ALERT_HANDSHAKE_FAILURE; // the HelloRetryRequest asked for it
        return DTLS_HELLO_ANSWERED;
    }
    return DTLS_HELLO_PROVEN;
}

// Build the HelloRetryRequest for a ClientHello with no cookie. RFC 9147 sec 5.1: "a stateless server-cookie
// implementation requires the content or hash of the initial ClientHello (and HelloRetryRequest) to be stored in the
// cookie." The payload has the hash, and the part of the HelloRetryRequest that can change. The message has fewer
// octets than three times the smallest ClientHello that hello_read accepts. Thus the limit of that section always
// holds.
// @p out can be the place of the ClientHello.
static embed_word hello_retry(const embed_u8 *work, DtlsCookieWork *room, const DtlsServerGreetArgs *peer,
                              const Tls13ClientHello *ch, const embed_u8 *msg, embed_word msg_len, embed_u8 *out)
{
    const embed_bool share_wanted = (embed_bool)!ch->has_key_share;
    sha256.begin(room->mac);
    sha256.take(room->mac, msg, msg_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = room->payload, .src = sha256.finish(room->mac),
               .bytes = IDEMIP_SHA256_LEN);
    room->payload[IDEMIP_SHA256_LEN] = share_wanted ? 1u : 0u;
    const embed_word cookie_len = DtlsHandshake.cookie_make(
        work, room->mac, peer->cookie_key, Clock.ms, room->payload, EMBED_SIZEOF(room->payload), peer->peer_addr,
        peer->peer_addr_len, room->cookie, EMBED_SIZEOF(room->cookie));
    return retry_build(work, room->cookie, cookie_len, share_wanted, out);
}

// Connection-id negotiation (RFC 9146 / RFC 9147 §9). If the client offered a CID that we can hold, store it, and put
// it in the records that we send. Choose our own CID from the new ServerHello random (unique per connection), for the
// records that the client sends us.
static void protocore_dtls_negotiate_conn_id(DtlsConn *c, const Tls13ClientHello *ch)
{
    if (!ch->has_conn_id || ch->conn_id_len > PROTOCORE_DTLS_CID_MAX)
    {
        return;
    }
    c->cid_negotiated = EMBED_TRUE;
    c->peer_cid_len = (embed_u8)ch->conn_id_len;
    if (ch->conn_id_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->peer_cid, .src = ch->conn_id, .bytes = ch->conn_id_len);
    }
    c->local_cid_len = PROTOCORE_DTLS_CONN_LOCAL_CID_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->local_cid, .src = c->cfg.server_random,
               .bytes = PROTOCORE_DTLS_CONN_LOCAL_CID_LEN);
}

// Take a whole ClientHello. One with no cookie gets a HelloRetryRequest, and the connection stays at its start. One
// with a good cookie gets the whole server flight: the ServerHello and the encrypted messages of epoch 2. The handshake
// and application keys are then in place.
static int handle_client_hello(const embed_u8 *work, DtlsConn *c, const embed_u8 *msg, embed_word msg_len)
{
    const DtlsServerGreetArgs peer = {
        .cookie_key = c->cfg.cookie_key, .peer_addr = c->peer_addr, .peer_addr_len = c->peer_addr_len};
    const embed_u16 ch_seq = c->reasm.msg_seq; // the message_seq this ClientHello arrived as
    Tls13ClientHello ch;
    embed_u8 alert = 0u;
    const DtlsHello hello = hello_read(work, &c->cookie_work, &peer, msg, msg_len, ch_seq, &ch, &alert);
    if (hello == DTLS_HELLO_ANSWERED)
    {
        return fail(c, alert);
    }
    flight_reset(c); // this ClientHello starts a flight
    if (hello == DTLS_HELLO_PART)
    {
        // The client can lose this message, and it then sends its ClientHello again. Thus no timer runs for it.
        c->tx_msg_seq = 0u;
        const embed_word retry = hello_retry(work, &c->cookie_work, &peer, &ch, msg, msg_len, c->msgbuf);
        if (!flight_add(c, 0, c->msgbuf, retry))
        {
            return fail(c, ALERT_INTERNAL_ERROR);
        }
        flight_send(c, 0u);
        DtlsHandshake.reasm_init(work, &c->reasm, (embed_u16)(ch_seq + 1u), c->reasm_buf + 4,
                                 PROTOCORE_DTLS_CONN_REASM_CAP); // explicit cast: the field has 16 bits
        return 0;
    }

    // RFC 8446 §4.4.1: the transcript is message_hash(ClientHello1), then the HelloRetryRequest, then ClientHello2. The
    // cookie gives the first two.
    c->hello_ms = DtlsHandshake.cookie_time(work, ch.cookie);
    c->tx_msg_seq = 1u;
    transcript_start(c, c->transcript);
    Tls13MsgV.build_message_hash_args.out = c->msgbuf;
    Tls13MsgV.build_message_hash_args.cap = PROTOCORE_DTLS_CONN_MSG_CAP;
    Tls13MsgV.build_message_hash_args.ch1_hash = c->cookie_work.payload;
    Tls13Msg.build_message_hash(work);
    transcript_add(c, c->transcript, c->msgbuf, Tls13MsgV.n);
    const embed_word retry = retry_build(work, ch.cookie, ch.cookie_len,
                                         (embed_bool)(c->cookie_work.payload[IDEMIP_SHA256_LEN] != 0u), c->msgbuf);
    transcript_add(c, c->transcript, c->msgbuf, retry);

    protocore_dtls_negotiate_conn_id(c, &ch);

    // X25519 shared secret and the server's key_share.
    embed_u8 ecdhe[32];
    embed_u8 server_share[32];
    const embed_bool agreed = x25519.shared(c->sign_work, c->cfg.ephemeral_priv, ch.client_x25519, ecdhe);
    // The region lives as long as the connection. Thus the terms of the private key go out here.
    mmgr_buf_zero(c->sign_work, EMBED_SIZEOF(c->sign_work));
    if (!agreed)
    {
        // RFC 8446 sec 7.4.2: the shared secret came out all-zero. Thus the peer's key share was a
        // point of small order and the secret is a constant it chose. Abort (RFC 7748 sec 6.1).
        return fail(c, ALERT_ILLEGAL_PARAMETER);
    }
    x25519.public_key(c->sign_work, c->cfg.ephemeral_priv, server_share);
    mmgr_buf_zero(c->sign_work, EMBED_SIZEOF(c->sign_work));

    transcript_add(c, c->transcript, msg, msg_len); // transcript: ClientHello (CH2 when an HRR preceded it)

    flight_reset(c); // this ClientHello starts a fresh server flight (ServerHello..Finished)

    // ServerHello (epoch 0, plaintext).
    Tls13MsgV.build_server_hello_args.out = c->msgbuf;
    Tls13MsgV.build_server_hello_args.cap = DTLS_SMALL_MSG_CAP;
    Tls13MsgV.build_server_hello_args.random = c->cfg.server_random;
    // RFC 9147 sec 5: "DTLS servers MUST NOT echo the "legacy_session_id" value from the client"
    Tls13MsgV.build_server_hello_args.session_id = EMBED_NULL;
    Tls13MsgV.build_server_hello_args.session_id_len = 0u;
    Tls13MsgV.build_server_hello_args.share = server_share;
    Tls13MsgV.build_server_hello_args.share_len = 32;
    Tls13MsgV.build_server_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_server_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_server_hello_args.dtls = /*dtls=*/EMBED_TRUE;
    Tls13MsgV.build_server_hello_args.conn_id = c->cid_negotiated ? c->local_cid : EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = c->cid_negotiated ? c->local_cid_len : 0;
    Tls13Msg.build_server_hello(work);
    embed_word n = Tls13MsgV.n;
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(c, 0, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Handshake-traffic keys from Transcript-Hash(..ServerHello).
    embed_u8 hash[TLS13_SECRET_MAX];
    snapshot(c, c->transcript, hash);
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.bind.s = c->ks_store;
    // This handshake offers only TLS_AES_128_GCM_SHA256. Thus the hash of the schedule is SHA-256. The code states it,
    // and does not assume it, because the schedule binds either.
    Tls13KsV.bind.is384 = EMBED_FALSE;
    Tls13Ks.early(work);
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ch_sh_hash = hash;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13Ks.handshake(work);
    mmgr_buf_zero(ecdhe, EMBED_SIZEOF(ecdhe)); // every epoch-2 and epoch-3 key derives from these 32 bytes
    DtlsRecord.keys_derive(work, &c->ep2_srv, DTLS_CIPHER_AES_128_GCM_SHA256, 2, c->ks.s + TLS13_KS_SERVER_HS);
    DtlsRecord.keys_derive(work, &c->ep2_cli, DTLS_CIPHER_AES_128_GCM_SHA256, 2, c->ks.s + TLS13_KS_CLIENT_HS);
    // Explicit casts: each flag is 0 or 1, and the word of them all has no branch
    c->ep2_ready = (embed_bool)(((embed_u32)c->ep2_srv.ready & (embed_u32)c->ep2_cli.ready) != 0u);

    // Raw Public Key negotiation (RFC 7250). If the client offered server_certificate_type = RawPublicKey, answer with
    // that type in EncryptedExtensions. Then send our Ed25519 SubjectPublicKeyInfo as the Certificate, in place of the
    // X.509 chain. Additive: a client that does not ask still gets X.509.
    embed_bool rpk = EMBED_FALSE;
#if PROTOCORE_ENABLE_TLS_RPK
    rpk = ch.offers_rpk_server_cert;
#endif
    // RFC 7250 sec 4.2 outcome 2: a client that sent the extension named the only types that it accepts. We answer with
    // X.509 when it is in that list, and with RawPublicKey only when this build has it. With neither in common, the
    // handshake terminates, and we do not send a type that the client refuses.
    if (ch.has_server_cert_type && !ch.offers_x509_server_cert && !rpk)
    {
        return fail(c, ALERT_UNSUPPORTED_CERTIFICATE);
    }

    // EncryptedExtensions.
    Tls13MsgV.build_encrypted_extensions_empty_args.out = c->msgbuf;
    Tls13MsgV.build_encrypted_extensions_empty_args.cap = DTLS_SMALL_MSG_CAP;
    Tls13MsgV.build_encrypted_extensions_empty_args.rpk_server_cert = rpk;
    Tls13MsgV.build_encrypted_extensions_empty_args.alpn = EMBED_NULL;
    Tls13Msg.build_encrypted_extensions_empty(work);
    n = Tls13MsgV.n;
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Certificate (X.509 chain, or the RFC 7250 RawPublicKey when negotiated).
#if PROTOCORE_ENABLE_TLS_RPK
    if (rpk)
    {
        embed_u8 ed_pub[IDEMIP_ED25519_KEY_LEN];
        ed25519.public_key(c->sign_work, c->cfg.ed25519_seed, ed_pub);
        mmgr_buf_zero(c->sign_work, EMBED_SIZEOF(c->sign_work));
        embed_word tls13_rpk_n = Tls13Rpk.build_certificate(work, c->msgbuf, PROTOCORE_DTLS_CONN_MSG_CAP, ed_pub);
        n = tls13_rpk_n;
    }
    else
#endif
    {
        Tls13MsgV.build_certificate_args.out = c->msgbuf;
        Tls13MsgV.build_certificate_args.cap = PROTOCORE_DTLS_CONN_MSG_CAP;
        Tls13MsgV.build_certificate_args.cert_der = c->cfg.cert_der;
        Tls13MsgV.build_certificate_args.cert_len = c->cfg.cert_len;
        Tls13Msg.build_certificate(work);
        n = Tls13MsgV.n;
    }
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // CertificateVerify signs Transcript-Hash(..Certificate).
    snapshot(c, c->transcript, hash);
    Tls13MsgV.build_cert_verify_args.sign_work = c->sign_work;
    Tls13MsgV.build_cert_verify_args.out = c->msgbuf;
    Tls13MsgV.build_cert_verify_args.cap = DTLS_SMALL_MSG_CAP;
    Tls13MsgV.build_cert_verify_args.transcript_hash = hash;
    Tls13MsgV.build_cert_verify_args.hash_len = c->ks.len;
    Tls13MsgV.build_cert_verify_args.seed = c->cfg.ed25519_seed;
    Tls13Msg.build_cert_verify(work);
    n = Tls13MsgV.n;
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Server Finished over Transcript-Hash(..CertificateVerify).
    snapshot(c, c->transcript, hash);
    embed_u8 verify[TLS13_SECRET_MAX];
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.finished_args.base_secret = c->ks.s + TLS13_KS_SERVER_HS;
    Tls13KsV.finished_args.transcript_hash = hash;
    Tls13KsV.finished_args.out = verify;
    Tls13Ks.finished_mac(work);
    Tls13MsgV.build_finished_args.out = c->msgbuf;
    Tls13MsgV.build_finished_args.cap = DTLS_SMALL_MSG_CAP;
    Tls13MsgV.build_finished_args.verify_data = verify;
    Tls13MsgV.build_finished_args.verify_len = c->ks.len;
    Tls13Msg.build_finished(work);
    n = Tls13MsgV.n;
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Application-traffic keys from Transcript-Hash(..server Finished); this hash also verifies the
    // client's Finished.
    snapshot(c, c->transcript, c->hs_finished_hash);
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.step.ch_sfin_hash = c->hs_finished_hash;
    Tls13Ks.master(work);
    DtlsRecord.keys_derive(work, &c->app_write, DTLS_CIPHER_AES_128_GCM_SHA256, 3, c->ks.s + TLS13_KS_SERVER_AP);
    c->read_epoch = DTLS_EPOCH_APP;
    DtlsRecord.keys_derive(work, &c->app_read[DTLS_EPOCH_APP & 1u].keys, DTLS_CIPHER_AES_128_GCM_SHA256, DTLS_EPOCH_APP,
                           c->ks.s + TLS13_KS_CLIENT_AP);
    c->app_ready = (embed_bool)(((embed_u32)c->ep2_ready & (embed_u32)c->app_write.ready &
                                 (embed_u32)c->app_read[DTLS_EPOCH_APP & 1u].keys.ready) != 0u);
    if (!c->app_ready)
    {
        return fail(c, ALERT_INTERNAL_ERROR); // the pool had no room for a derivation
    }

    flight_send(c, 0u);
    flight_arm(c); // await the client Finished
    c->state = DTLS_CONN_STATE_WAIT_FINISHED;
    c->next_recv_msg_seq = (embed_u16)(ch_seq + 1);
    DtlsHandshake.reasm_init(work, &c->reasm, c->next_recv_msg_seq, c->reasm_buf + 4, PROTOCORE_DTLS_CONN_REASM_CAP);
    return 0;
}

// Verify the client's Finished and complete the handshake.
static int handle_client_finished(const embed_u8 *work, DtlsConn *c, const embed_u8 *msg, embed_word msg_len)
{
    if (msg_len != 4 + c->ks.len) // the caller knows the type of the message
    {
        return fail(c, ALERT_DECODE_ERROR);
    }
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.finished_args.base_secret = c->ks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = c->hs_finished_hash;
    Tls13KsV.finished_args.out = c->ks.s + TLS13_KS_VERIFY;
    Tls13Ks.finished_mac(work);
    if (!span.eq(c->ks.s + TLS13_KS_VERIFY, msg + 4, c->ks.len))
    {
        return fail(c, ALERT_DECRYPT_ERROR);
    }
    transcript_add(c, c->transcript, msg, msg_len);
    c->state = DTLS_CONN_STATE_DONE;
    c->hs_done = EMBED_TRUE;
    c->newest++;
    flight_answered(c); // the Finished is the ACK of the whole flight (sec 7.1)
    flight_reset(c);
    // The next message of the client is one behind the handshake (RFC 9147 sec 5.8.4).
    DtlsHandshake.reasm_init(work, &c->reasm, (embed_u16)(c->next_recv_msg_seq + 1u), c->reasm_buf + 4,
                             PROTOCORE_DTLS_CONN_REASM_CAP); // explicit cast: the field has 16 bits
    return 0;
}

static int dispatch_message(const embed_u8 *work, DtlsConn *c, const embed_u8 *tls_msg, embed_word tls_len)
{
    if (c->state == DTLS_CONN_STATE_START && tls_msg[0] == TLS_HS_CLIENT_HELLO)
    {
        return handle_client_hello(work, c, tls_msg, tls_len);
    }
    if (c->state == DTLS_CONN_STATE_WAIT_FINISHED && tls_msg[0] == TLS_HS_FINISHED)
    {
        return handle_client_finished(work, c, tls_msg, tls_len);
    }
    return fail(c, ALERT_UNEXPECTED_MESSAGE);
}

// Write the 4-byte TLS header of a message at @p out. The transcript has this form of it (RFC 9147 sec 5.2).
static void tls_header_put(embed_u8 *out, embed_u8 msg_type, embed_u32 length)
{
    out[0] = msg_type;
    out[1] = (embed_u8)(length >> 16); // explicit casts: one octet each of a number of 24 bits
    out[2] = (embed_u8)(length >> 8);
    out[3] = (embed_u8)length;
}

// Parse and reassemble the DTLS handshake fragments in the payload of one record, and dispatch each complete TLS
// message.
static int drive_handshake(const embed_u8 *work, DtlsConn *c, const embed_u8 *payload, embed_word plen)
{
    embed_word p = 0;
    while (p < plen)
    {
        DtlsHsHeader hh;
        const embed_word used = DtlsHandshake.header_parse(work, payload + p, plen - p, &hh);
        if (!used)
        {
            break;
        }
        p += used;
        if (c->state == DTLS_CONN_STATE_DONE)
        {
            // The client sends its Finished again when the ACK of it did not arrive (RFC 9147 sec 5.8.3). Another
            // message in its place is an error of the client, because the record has protection.
            const embed_bool again = (embed_bool)(hh.msg_seq == c->next_recv_msg_seq);
            if (again && hh.msg_type != TLS_HS_FINISHED)
            {
                return fail(c, ALERT_UNEXPECTED_MESSAGE);
            }
            if (again)
            {
                c->hs_ack_sent = EMBED_FALSE;
            }
            continue;
        }
        // The cookie exchange needs no state. Thus the first ClientHello and the second one can each start a handshake.
        if (c->state == DTLS_CONN_STATE_START && hh.msg_seq <= 1u && hh.msg_seq != c->reasm.msg_seq)
        {
            DtlsHandshake.reasm_init(work, &c->reasm, hh.msg_seq, c->reasm_buf + 4, PROTOCORE_DTLS_CONN_REASM_CAP);
        }
        const int r = DtlsHandshake.reasm_add(work, &c->reasm, &hh); // ignores fragments for other message_seqs
        if (r < 0)
        {
            return fail(c, reasm_alert(r));
        }
        if (r == 1)
        {
            // Rebuild the TLS handshake structure (4-byte header + reassembled body) for the transcript.
            tls_header_put(c->reasm_buf, c->reasm.msg_type, c->reasm.length);
            if (dispatch_message(work, c, c->reasm_buf, 4 + c->reasm.length) < 0)
            {
                return -1;
            }
        }
    }
    return 0;
}

// Take an ACK of the client for the flight in progress (RFC 9147 sec 7.2). The next send leaves out what it names.
// "Once all the messages in a flight have been acknowledged, the implementation MUST cancel all retransmissions of that
// flight." After an ACK that names a new record, the open part goes out again at once. An ACK with no numbers asks for
// the same (sec 7.1). An ACK that tells no news starts no send, because the client can send one for each record.
static void process_ack(const embed_u8 *work, DtlsConn *c, const embed_u8 *body, embed_word len)
{
    const embed_word before = flight_open(c);
    if (!c->awaiting_reply || c->state != DTLS_CONN_STATE_WAIT_FINISHED)
    {
        return;
    }
    DtlsRecordNumber number;
    for (embed_word at = 0u; DtlsHandshake.ack_at(work, body, len, at, &number); at++)
    {
        flight_ack(c, &number);
    }
    const embed_word open = flight_open(c);
    const embed_bool empty = (embed_bool)(len == 2u && (body[0] | body[1]) == 0u);
    if (open == 0u)
    {
        flight_answered(c);
    }
    else if ((open < before || empty) && flight_again(c))
    {
        flight_send(c, 0u);
    }
}

// If the record @p pt starts with a fragment of a ClientHello. Its message_seq is 0 or 1 (RFC 9147 sec 5.2).
static embed_bool hello_head(const embed_u8 *work, const DtlsPlaintext *pt, DtlsHsHeader *head)
{
    return (embed_bool)(pt->content_type == PROTOCORE_DTLS_CT_HANDSHAKE && pt->epoch == 0u &&
                        DtlsHandshake.header_parse(work, pt->fragment, pt->frag_len, head) != 0u &&
                        head->msg_type == TLS_HS_CLIENT_HELLO && head->msg_seq <= 1u);
}

// If that fragment is a whole message, and one that the server has room for.
static embed_bool hello_whole(const DtlsHsHeader *head)
{
    return (embed_bool)(head->frag_length == head->length && head->length <= PROTOCORE_DTLS_CONN_REASM_CAP);
}

// Read a second copy of the ClientHello that started this handshake. RFC 9147 sec 5.8.1: a flight that arrives again
// starts a new send of the answer, when the client acknowledged no part of that answer. The cookie proves who sent the
// copy.
static void hello_copy(const embed_u8 *work, DtlsConn *c, const DtlsPlaintext *pt)
{
    const DtlsServerGreetArgs peer = {
        .cookie_key = c->cfg.cookie_key, .peer_addr = c->peer_addr, .peer_addr_len = c->peer_addr_len};
    DtlsHsHeader hh;
    if (!hello_head(work, pt, &hh) || hh.msg_seq != 1u || !hello_whole(&hh) || flight_open(c) != c->flight_count)
    {
        return;
    }
    Tls13ClientHello ch;
    embed_u8 alert = 0u;
    tls_header_put(c->msgbuf, hh.msg_type, hh.length);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->msgbuf + 4, .src = hh.fragment, .bytes = hh.length);
    if (hello_read(work, &c->cookie_work, &peer, c->msgbuf, 4u + hh.length, hh.msg_seq, &ch, &alert) ==
            DTLS_HELLO_PROVEN &&
        DtlsHandshake.cookie_time(work, ch.cookie) == c->hello_ms && flight_again(c))
    {
        flight_send(c, 0u);
    }
}

// One-record outcome for the protocore_dtls_conn_process datagram walk.
EMBED_ENUM_BYTE(DtlsRecStep,
                DTLS_REC_STEP_NEXT,  // Record consumed. Continue the walk of the datagram.
                DTLS_REC_STEP_STOP,  // Malformed or short record. Stop the walk, and leave the rest.
                DTLS_REC_STEP_FATAL, // A fatal error, already recorded through fail(). The caller returns -1.
);

// Process one ciphertext (epoch-2) record at dgram[*off], and move *off past a correct record.
static DtlsRecStep process_ciphertext_record(const embed_u8 *work, DtlsConn *c, const embed_u8 *dgram, embed_word len,
                                             embed_word *off)
{
    const embed_word rlen = ciphertext_record_len(c, dgram + *off, len - *off);
    if (!rlen)
    {
        return DTLS_REC_STEP_STOP; // malformed header; stop the walk of the datagram
    }
    // sec 4.5.2: a receiver SHOULD discard invalid records with no error, and keep the association. An implementation
    // that answers with a fatal alert is open to DoS attacks, because UDP forgery is easy. A record for an epoch whose
    // keys do not exist yet is one such record. The code skips it, and does not answer it.
    if (!c->ep2_ready)
    {
        *off += rlen;
        return DTLS_REC_STEP_NEXT;
    }
    embed_u8 inner[PROTOCORE_DTLS_CONN_REASM_CAP + PROTOCORE_DTLS_TAG_LEN];
    DtlsCiphertext info;
    embed_u64 next = c->replay_ep2.seeded ? c->replay_ep2.highest + 1 : 0;
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(work, &c->ep2_cli, next, dgram + *off, rlen, inner, EMBED_SIZEOF(inner), &info,
                             c->cid_negotiated ? c->local_cid : EMBED_NULL, c->cid_negotiated ? c->local_cid_len : 0);
    if (!dtls_record_ok)
    {
        // The same sec 4.5.2 rule: the code discards a record that fails its AEAD, and the association continues. One
        // forged datagram must not end a live connection.
        *off += rlen;
        return DTLS_REC_STEP_NEXT;
    }
    *off += rlen;
    dtls_record_ok = DtlsRecord.replay_check(work, &c->replay_ep2, info.seq);
    if (!dtls_record_ok)
    {
        return DTLS_REC_STEP_NEXT; // replay: drop, but continue with the datagram
    }
    DtlsRecord.replay_mark(work, &c->replay_ep2, info.seq);
    embed_bool is_hs = (info.content_type == PROTOCORE_DTLS_CT_HANDSHAKE);
    if (is_hs)
    {
        c->rx_ep2_seq = info.seq; // the client Finished's record number, for the completion ACK
    }
    if (info.content_type == PROTOCORE_DTLS_CT_ACK)
    {
        process_ack(work, c, inner, info.pt_len); // the client acknowledged our flight
    }
    else if (is_hs && drive_handshake(work, c, inner, info.pt_len) < 0)
    {
        return DTLS_REC_STEP_FATAL;
    }
    return DTLS_REC_STEP_NEXT;
}

// Process one plaintext (epoch-0) record at dgram[*off], and move *off past a correct record.
//
// Anyone can make a record with no protection. After the ClientHello, the client protects each message (RFC 9147 sec
// 6.1). Thus a plaintext record then starts one more send of the flight at most, and the association continues (sec
// 4.5.2). An ACK with no protection comes from a client that did not get the ServerHello (sec 7.1). It counts one time
// in each flight, and the numbers in it count for nothing.
static DtlsRecStep process_plaintext_record(const embed_u8 *work, DtlsConn *c, const embed_u8 *dgram, embed_word len,
                                            embed_word *off)
{
    DtlsPlaintext pt;
    const embed_word rlen = DtlsRecord.plaintext_parse(work, dgram + *off, len - *off, &pt);
    if (!rlen)
    {
        return DTLS_REC_STEP_STOP;
    }
    *off += rlen;
    const embed_bool is_hs = (embed_bool)(pt.content_type == PROTOCORE_DTLS_CT_HANDSHAKE);
    if (c->state == DTLS_CONN_STATE_START && is_hs)
    {
        // The answer to a ClientHello has the record number of that ClientHello. Thus the numbers of this end go up
        // from the HelloRetryRequest to the ServerHello, with no state between the two.
        c->tx_seq_ep0 = pt.seq;
        return drive_handshake(work, c, pt.fragment, pt.frag_len) < 0 ? DTLS_REC_STEP_FATAL : DTLS_REC_STEP_NEXT;
    }
    if (c->state == DTLS_CONN_STATE_WAIT_FINISHED && is_hs)
    {
        hello_copy(work, c, &pt);
    }
    if (c->state == DTLS_CONN_STATE_WAIT_FINISHED && pt.content_type == PROTOCORE_DTLS_CT_ACK && c->awaiting_reply &&
        c->retransmits == 0u)
    {
        (void)flight_again(c); // it is the second copy
        flight_send(c, 0u);
    }
    return DTLS_REC_STEP_NEXT;
}

// Seal one record under the write keys of the application epoch. The result is its length, or 0.
static embed_word app_put(const embed_u8 *work, DtlsConn *c, embed_u8 type, const embed_u8 *body, embed_word len,
                          embed_u8 *out, embed_word out_cap)
{
    return DtlsRecord.protect(work, &c->app_write, c->tx_seq_app++, type, body, len, out, out_cap,
                              c->cid_negotiated ? c->peer_cid : EMBED_NULL, c->cid_negotiated ? c->peer_cid_len : 0);
}

// Write an ACK of one record (RFC 9147 sec 7). The result is its length, or 0.
static embed_word ack_put(const embed_u8 *work, DtlsConn *c, const DtlsRecordNumber *rn, embed_u8 *out,
                          embed_word out_cap)
{
    const embed_word len = DtlsHandshake.ack_build(work, rn, 1, c->msgbuf, PROTOCORE_DTLS_CONN_MSG_CAP);
    return app_put(work, c, PROTOCORE_DTLS_CT_ACK, c->msgbuf, len, out, out_cap);
}

// Called above its definition; the ACK helper below reads the handshake state through it.
void protocore_dtls_server_established(const embed_u8 *work);

// When the client Finished completes the handshake, acknowledge it. Thus the client stops the retransmissions of its
// final flight (RFC 9147 §5.8.3). The ACK is a content-type-26 record in the highest available epoch (3, application).
// It covers the epoch-2 Finished record (§7). Sent at most one time.
static void maybe_send_completion_ack(const embed_u8 *work, DtlsConn *c, embed_u8 *out, embed_word out_cap,
                                      embed_word *out_len)
{
    DtlsServerV.established_args.c = c;
    protocore_dtls_server_established(work);
    if (!DtlsServerV.ok || c->hs_ack_sent)
    {
        return;
    }
    const DtlsRecordNumber rn = {2, c->rx_ep2_seq};
    const embed_word rec = ack_put(work, c, &rn, out + *out_len, out_cap - *out_len);
    if (rec)
    {
        *out_len += rec;
        c->hs_ack_sent = EMBED_TRUE;
    }
}

// Move the application traffic secret at @p secret_at to its next generation, in its place. RFC 9147 sec 8 has the rule
// of RFC 8446 sec 7.2, with the label prefix of DTLS.
static void app_secret_next(const embed_u8 *work, DtlsConn *c, embed_word secret_at)
{
    embed_u8 *const secret = c->ks.s + secret_at;
    embed_u8 *const next = c->ks.s + TLS13_KS_VERIFY; // The Finished of the client left this term.
    Tls13KsV.bind.kdf = c->ks.kdf;
    Tls13KsV.bind.is384 = c->ks.is384;
    Tls13KsV.derive_args.work = c->ks.s + TLS13_KS_WORK;
    Tls13KsV.derive_args.secret = secret;
    Tls13KsV.derive_args.label = "traffic upd";
    Tls13KsV.derive_args.out = next;
    Tls13KsV.derive_args.out_len = c->ks.len;
    Tls13Ks.expand_label(work);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = secret, .src = next, .bytes = c->ks.len);
    mmgr_buf_zero(next, TLS13_SECRET_MAX);
}

// The client updated its keys: the next read epoch takes the place of the epoch before the last one. The keys of the
// last epoch stay, because the ACK can fail to arrive and because records can come late (RFC 9147 sec 8).
static void app_read_next(const embed_u8 *work, DtlsConn *c)
{
    c->read_epoch++;
    DtlsAppRead *const side = &c->app_read[c->read_epoch & 1u];
    app_secret_next(work, c, TLS13_KS_CLIENT_AP);
    DtlsRecord.keys_derive(work, &side->keys, DTLS_CIPHER_AES_128_GCM_SHA256, c->read_epoch,
                           c->ks.s + TLS13_KS_CLIENT_AP);
    DtlsRecord.replay_init(work, &side->replay);
    side->failed = 0u;
    if (!side->keys.ready)
    {
        (void)fail(c, ALERT_INTERNAL_ERROR);
    }
}

// The read side for the epoch bits of a record, or EMBED_NULL (RFC 9147 sec 4.2.2).
static int app_read_place(const DtlsConn *c, embed_u8 first)
{
    const embed_u64 bits = first & 3u;
    if (!is_ciphertext(first) || c->state != DTLS_CONN_STATE_DONE)
    {
        return -1;
    }
    if (bits == (c->read_epoch & 3u))
    {
        return (int)(c->read_epoch & 1u); // explicit cast: 0 or 1
    }
    if (c->read_epoch > DTLS_EPOCH_APP && bits == ((c->read_epoch - 1u) & 3u))
    {
        return (int)((c->read_epoch - 1u) & 1u); // explicit cast: 0 or 1
    }
    return -1;
}

static DtlsAppRead *app_read_for(DtlsConn *c, embed_u8 first)
{
    const int place = app_read_place(c, first);
    return place < 0 ? EMBED_NULL : &c->app_read[place];
}

// Take a NewConnectionId of the client (RFC 9147 sec 9). With cid_immediate, the first ID that has room is in each
// record from now on. The code drops the spare ones, as the section permits.
static int new_cid_take(DtlsConn *c, const embed_u8 *body, embed_word len)
{
    if (!c->cid_negotiated || c->peer_cid_len == 0u)
    {
        return fail(c, ALERT_UNEXPECTED_MESSAGE);
    }
    const embed_word list = len >= 3u ? ((embed_word)body[0] << 8) | body[1] : 0u;
    if (len != list + 3u)
    {
        return fail(c, ALERT_DECODE_ERROR);
    }
    const embed_u8 usage = body[len - 1u];
    if (usage > 1u)
    {
        return fail(c, ALERT_ILLEGAL_PARAMETER);
    }
    const embed_u8 *chosen = EMBED_NULL;
    embed_word at = 2u;
    while (at < 2u + list)
    {
        const embed_u8 *const cid = body + at;
        at += 1u + (embed_word)cid[0];
        if (chosen == EMBED_NULL && cid[0] <= PROTOCORE_DTLS_CID_MAX)
        {
            chosen = cid;
        }
    }
    if (at != 2u + list)
    {
        return fail(c, ALERT_DECODE_ERROR);
    }
    if (usage == 1u)
    {
        return 0;
    }
    if (chosen == EMBED_NULL)
    {
        return fail(c, ALERT_ILLEGAL_PARAMETER);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->peer_cid, .src = chosen + 1u, .bytes = chosen[0]);
    c->peer_cid_len = chosen[0];
    return 0;
}

// Take one whole message behind the handshake. @p last tells that it ends its record. A KeyUpdate changes the keys,
// thus no message follows it there (RFC 8446 sec 5.1).
static int post_message_take(const embed_u8 *work, DtlsConn *c, embed_bool last)
{
    const embed_u8 *const body = c->reasm_buf + 4;
    const embed_word len = c->reasm.length;
    switch (c->reasm.msg_type)
    {
    case PROTOCORE_TLS_HS_KEY_UPDATE:
        if (!last)
        {
            return fail(c, ALERT_UNEXPECTED_MESSAGE);
        }
        if (len != 1u)
        {
            return fail(c, ALERT_DECODE_ERROR);
        }
        if (body[0] > 1u)
        {
            return fail(c, ALERT_ILLEGAL_PARAMETER);
        }
        c->update_due = (embed_bool)(c->update_due || body[0] == 1u);
        app_read_next(work, c);
        return 0;
    case PROTOCORE_DTLS_HS_NEW_CID:
        return new_cid_take(c, body, len);
    case PROTOCORE_DTLS_HS_REQUEST_CID:
        if (!c->cid_negotiated || c->local_cid_len == 0u)
        {
            return fail(c, ALERT_UNEXPECTED_MESSAGE);
        }
        c->cid_due = EMBED_TRUE;
        return len == 1u ? 0 : fail(c, ALERT_DECODE_ERROR);
    default:
        return fail(c, ALERT_UNEXPECTED_MESSAGE);
    }
}

// Take the handshake messages of one record of an application epoch. The ACK names the record when this end processed
// or kept each message in it, a second copy of one included (RFC 9147 sec 7).
static void post_handshake_take(const embed_u8 *work, DtlsConn *c, const embed_u8 *plain, const DtlsCiphertext *info)
{
    embed_word at = 0u;
    while (at < info->pt_len)
    {
        DtlsHsHeader part;
        const embed_word used = DtlsHandshake.header_parse(work, plain + at, info->pt_len - at, &part);
        if (used == 0u)
        {
            (void)fail(c, ALERT_DECODE_ERROR);
            return;
        }
        at += used;
        // Explicit cast: the distance of two numbers of 16 bits, thus a wrap is safe
        const embed_i16 ahead = (embed_i16)(embed_u16)(part.msg_seq - c->reasm.msg_seq);
        if (ahead > 0)
        {
            return; // a message before it did not arrive. The client sends this one again
        }
        const int state = ahead == 0 ? DtlsHandshake.reasm_add(work, &c->reasm, &part) : 0;
        if (state < 0)
        {
            (void)fail(c, reasm_alert(state));
            return;
        }
        if (state == 1)
        {
            if (post_message_take(work, c, (embed_bool)(at == info->pt_len)) < 0)
            {
                return;
            }
            DtlsHandshake.reasm_init(work, &c->reasm, (embed_u16)(c->reasm.msg_seq + 1u), c->reasm_buf + 4,
                                     PROTOCORE_DTLS_CONN_REASM_CAP); // explicit cast: the field has 16 bits
        }
    }
    c->ack_rn = (DtlsRecordNumber){.epoch = info->epoch, .seq = info->seq};
    c->ack_due = EMBED_TRUE;
}

// Write a copy of the message in flight, in a record of its own. The result is its length, or 0.
static embed_word post_put(const embed_u8 *work, DtlsConn *c, embed_u8 *out, embed_word out_cap)
{
    // RFC 9147 sec 9: a server can answer a request with no ID at all: an empty list, then cid_spare
    static const embed_u8 NO_CID[3] = {0u, 0u, 1u};
    static const embed_u8 QUIET[1] = {0u}; // update_not_requested
    static const embed_u8 ASKS[1] = {1u};  // update_requested
    const embed_bool is_update = (embed_bool)(c->post_type == PROTOCORE_TLS_HS_KEY_UPDATE);
    const embed_u8 *const update = c->update_asks ? ASKS : QUIET;
    const embed_u8 *const body = is_update ? update : NO_CID;
    const embed_u32 len = is_update ? EMBED_SIZEOF(QUIET) : EMBED_SIZEOF(NO_CID);
    const embed_word whole = DtlsHandshake.frag_build(work, c->post_type, c->post_msg_seq, len, 0u, body, len,
                                                      c->msgbuf, PROTOCORE_DTLS_CONN_MSG_CAP);
    c->post_seq[c->retransmits] = c->tx_seq_app;
    return app_put(work, c, PROTOCORE_DTLS_CT_HANDSHAKE, c->msgbuf, whole, out, out_cap);
}

// Start one message behind the handshake: the answer to a request for an ID, or else a KeyUpdate. One message is in
// flight at a time.
static embed_word post_begin(const embed_u8 *work, DtlsConn *c, embed_u8 *out, embed_word out_cap)
{
    c->post_type = c->cid_due ? PROTOCORE_DTLS_HS_NEW_CID : PROTOCORE_TLS_HS_KEY_UPDATE;
    c->post_msg_seq = c->tx_msg_seq++;
    c->update_due = (embed_bool)(c->cid_due && c->update_due);
    c->cid_due = EMBED_FALSE;
    c->probe_copies = 0u;
    flight_arm(c);
    return post_put(work, c, out, out_cap);
}

// Take an ACK of the client. One that names a copy of the message in flight ends the wait for it. The write keys move
// after the ACK of a KeyUpdate, and not before it (RFC 9147 sec 8).
static void post_ack_take(const embed_u8 *work, DtlsConn *c, const embed_u8 *body, embed_word len)
{
    DtlsRecordNumber number;
    embed_bool found = EMBED_FALSE;
    for (embed_word at = 0u; c->awaiting_reply && DtlsHandshake.ack_at(work, body, len, at, &number); at++)
    {
        for (embed_u8 copy = 0u; copy <= c->retransmits; copy++)
        {
            if (number.epoch == c->app_write.epoch && number.seq == c->post_seq[copy])
            {
                found = EMBED_TRUE;
                c->probe_acked = (embed_bool)(((embed_u32)c->probe_acked | ((c->probe_copies >> copy) & 1u)) != 0u);
            }
        }
    }
    if (!found)
    {
        return;
    }
    flight_answered(c);
    if (c->post_type == PROTOCORE_TLS_HS_KEY_UPDATE)
    {
        c->update_asks = EMBED_FALSE;
        app_secret_next(work, c, TLS13_KS_SERVER_AP);
        DtlsRecord.keys_derive(work, &c->app_write, DTLS_CIPHER_AES_128_GCM_SHA256, c->app_write.epoch + 1u,
                               c->ks.s + TLS13_KS_SERVER_AP);
        c->tx_seq_app = 0u;
        if (!c->app_write.ready)
        {
            (void)fail(c, ALERT_INTERNAL_ERROR); // the pool had no room for the derivation
        }
    }
}

// Take an alert of the client (RFC 8446 sec 6). A close_notify gets the close_notify of this end, and the connection
// then ends. Each other one ends it at once, and a user_canceled asks for nothing.
static void app_alert_take(DtlsConn *c, const embed_u8 *alert, embed_word len)
{
    if (len == 2u && alert[1] == ALERT_USER_CANCELED)
    {
        return;
    }
    if (len == 2u && alert[1] == 0u)
    {
        c->close_due = EMBED_TRUE;
        return;
    }
    (void)fail(c, 0u);
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_dtls_server_init(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = DtlsServerV.init_args.c;
    const DtlsServerConfig *cfg = DtlsServerV.init_args.cfg;
    const embed_u8 *peer_addr = DtlsServerV.init_args.peer_addr;
    embed_word peer_addr_len = DtlsServerV.init_args.peer_addr_len;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = c, .bytes = EMBED_SIZEOF(*c), .val = 0);
    c->cfg = *cfg;
    c->state = DTLS_CONN_STATE_START;
    // sec 4.3: the path's datagram size bounds every fragment this connection emits. A caller that
    // knows its own path states it; one that does not gets the size no path may fall below.
    c->pmtu = cfg->pmtu;
    if (c->pmtu == 0)
    {
        c->pmtu = PROTOCORE_DTLS_PMTU_DEFAULT;
    }
    if (peer_addr && peer_addr_len)
    {
        if (peer_addr_len > PROTOCORE_DTLS_PEER_ADDR_MAX)
        {
            peer_addr_len = PROTOCORE_DTLS_PEER_ADDR_MAX;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->peer_addr, .src = peer_addr, .bytes = peer_addr_len);
        c->peer_addr_len = (embed_u8)peer_addr_len;
    }
    c->transcript = c->hash_work;
    c->pto_ms = PROTOCORE_DTLS_PTO_INITIAL_MS;
    DtlsRecord.replay_init(work, &c->replay_ep2);
    DtlsRecord.replay_init(work, &c->app_read[DTLS_EPOCH_APP & 1u].replay);
    c->next_recv_msg_seq = 0;
    DtlsHandshake.reasm_init(work, &c->reasm, 0, c->reasm_buf + 4, PROTOCORE_DTLS_CONN_REASM_CAP);
}

// The octets that one datagram of the connection can have, of the @p room that the caller gave.
static embed_word datagram_room(const DtlsConn *c, embed_word room)
{
    return room < c->pmtu ? room : c->pmtu;
}

void protocore_dtls_server_process(const embed_u8 *work)
{
    DtlsConn *c = DtlsServerV.process_args.c;
    const embed_u8 *dgram = DtlsServerV.process_args.dgram;
    embed_word len = DtlsServerV.process_args.len;
    embed_u8 *out = DtlsServerV.process_args.out;
    const embed_word out_cap = datagram_room(c, DtlsServerV.process_args.out_cap);

    if (c->state == DTLS_CONN_STATE_FAILED)
    {
        DtlsServerV.n = -1;
        return;
    }
    embed_word out_len = 0;
    embed_word off = 0;
    DtlsRecStep step = DTLS_REC_STEP_NEXT;
    while (off < len && step == DTLS_REC_STEP_NEXT)
    {
        step = is_ciphertext(dgram[off]) ? process_ciphertext_record(work, c, dgram, len, &off)
                                         : process_plaintext_record(work, c, dgram, len, &off);
    }
    if (step == DTLS_REC_STEP_FATAL)
    {
        DtlsServerV.n = -1;
        return;
    }

    maybe_send_completion_ack(work, c, out, out_cap, &out_len);
    out_len += flight_put(work, c, out + out_len, out_cap - out_len);
    if (out_len == 0u && c->flight_burst == 0u && c->flight_next < c->flight_count)
    {
        (void)fail(c, ALERT_INTERNAL_ERROR); // a flight is due, and not one record of it fits
        DtlsServerV.n = -1;
        return;
    }
    DtlsServerV.n = (int)out_len;
}

void protocore_dtls_server_greet(const embed_u8 *work)
{
    const DtlsServerGreetArgs peer = DtlsServerV.greet_args;
    DtlsServerV.hello = DTLS_HELLO_NONE;
    DtlsServerV.n = 0;
    DtlsPlaintext pt;
    DtlsHsHeader hh;
    if (DtlsRecord.plaintext_parse(work, peer.dgram, peer.len, &pt) == 0u || !hello_head(work, &pt, &hh))
    {
        return;
    }
    if (!hello_whole(&hh))
    {
        DtlsServerV.hello = DTLS_HELLO_PART;
        return;
    }
    // The work lives for this call only. With no room for it, the client gets no answer and sends its ClientHello
    // again.
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    DtlsGreetWork *const room =
        (DtlsGreetWork *)guard->temporary_buf_alloc(EMBED_SIZEOF(DtlsGreetWork), protocore_secure_owner());
    if (room == EMBED_NULL)
    {
        return;
    }
    Tls13ClientHello ch;
    embed_u8 alert = 0u;
    tls_header_put(room->msg, hh.msg_type, hh.length);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = room->msg + 4, .src = hh.fragment, .bytes = hh.length);
    const embed_word whole = 4u + hh.length;
    DtlsServerV.hello = hello_read(work, &room->cookie, &peer, room->msg, whole, hh.msg_seq, &ch, &alert);
    embed_word rec = 0u;
    if (DtlsServerV.hello == DTLS_HELLO_PROVEN)
    {
        DtlsServerV.hello_ms = DtlsHandshake.cookie_time(work, ch.cookie);
    }
    else if (DtlsServerV.hello == DTLS_HELLO_ANSWERED)
    {
        room->msg[0] = ALERT_LEVEL_FATAL;
        room->msg[1] = alert;
        rec =
            DtlsRecord.plaintext_build(work, PROTOCORE_DTLS_CT_ALERT, 0, pt.seq, room->msg, 2u, peer.out, peer.out_cap);
    }
    else
    {
        const embed_word retry = hello_retry(work, &room->cookie, &peer, &ch, room->msg, whole, room->msg);
        const embed_word frag =
            DtlsHandshake.frag_build(work, room->msg[0], 0u, (embed_u32)(retry - 4u), 0u, room->msg + 4,
                                     (embed_u32)(retry - 4u), room->answer, EMBED_SIZEOF(room->answer));
        rec = DtlsRecord.plaintext_build(work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, pt.seq, room->answer, frag, peer.out,
                                         peer.out_cap);
        DtlsServerV.hello = DTLS_HELLO_ANSWERED;
    }
    guard->buf_release((embed_u8 *)room, protocore_secure_owner());
    DtlsServerV.n = (int)rec; // explicit cast: out_cap bounds the record
}

void protocore_dtls_server_timeout_ms(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.timeout_ms_args.c;

    if (!c->awaiting_reply || c->state == DTLS_CONN_STATE_FAILED)
    {
        DtlsServerV.n = -1;
        return;
    }
    // Wrap-safe time left: (deadline - now) as a signed delta, clamped at 0 (already due).
    embed_i32 remaining = (embed_i32)(c->flight_sent_ms + c->pto_ms - Clock.ms);
    DtlsServerV.n = remaining > 0 ? remaining : 0;
}

void protocore_dtls_server_on_timeout(const embed_u8 *work)
{
    DtlsConn *c = DtlsServerV.on_timeout_args.c;
    embed_u8 *out = DtlsServerV.on_timeout_args.out;

    if (!c->awaiting_reply || c->state == DTLS_CONN_STATE_FAILED)
    {
        DtlsServerV.n = 0;
        return;
    }
    if ((embed_i32)(Clock.ms - (c->flight_sent_ms + c->pto_ms)) < 0)
    {
        DtlsServerV.n = 0; // not yet due (spurious / early wake-up)
        return;
    }
    if (Clock.ms - c->flight_first_ms >= PROTOCORE_DTLS_GIVE_UP_MS || !flight_again(c))
    {
        // The peer left. No alert goes out, because there is nobody to receive it.
        (void)fail(c, 0u);
        c->awaiting_reply = EMBED_FALSE;
        DtlsServerV.n = -1;
        return;
    }
    embed_word out_len = 0;
    if (c->state == DTLS_CONN_STATE_DONE)
    {
        out_len = post_put(work, c, out, datagram_room(c, DtlsServerV.on_timeout_args.out_cap));
    }
    else
    {
        if (c->retransmits == DTLS_COPY_SMALLER && c->cfg.pmtu == 0u)
        {
            flight_cut(c);
        }
        // A send of 10 records can stop before the end of the flight. The next one starts there.
        flight_send(c, c->flight_next);
        out_len = flight_put(work, c, out, datagram_room(c, DtlsServerV.on_timeout_args.out_cap));
    }
    DtlsServerV.n = out_len != 0u ? (int)out_len : -1; // explicit cast: a datagram has fewer than 65536 octets
}

void protocore_dtls_server_established(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.established_args.c;

    DtlsServerV.ok = c->state == DTLS_CONN_STATE_DONE && c->app_ready;
}

void protocore_dtls_server_alert(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.alert_args.c;

    DtlsServerV.value = c->alert;
}

void protocore_dtls_server_app_write_keys(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = DtlsServerV.app_write_keys_args.c;

    DtlsServerV.ptr = c->app_ready ? &c->app_write : EMBED_NULL;
}

void protocore_dtls_server_app_read_keys(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = DtlsServerV.app_read_keys_args.c;

    DtlsServerV.ptr = c->app_ready ? &c->app_read[c->read_epoch & 1u].keys : EMBED_NULL;
}

void protocore_dtls_server_local_cid(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.local_cid_args.c;
    embed_u8 *out = DtlsServerV.local_cid_args.out;

    if (!c->cid_negotiated || c->local_cid_len == 0)
    {
        DtlsServerV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = c->local_cid, .bytes = c->local_cid_len);
    DtlsServerV.n = c->local_cid_len;
}

void protocore_dtls_server_open_app(const embed_u8 *work)
{
    DtlsConn *c = DtlsServerV.open_app_args.c;
    const embed_u8 *rec = DtlsServerV.open_app_args.rec;
    embed_word rec_len = DtlsServerV.open_app_args.rec_len;
    embed_u8 *out = DtlsServerV.open_app_args.out;
    embed_word out_cap = DtlsServerV.open_app_args.out_cap;
    embed_word *out_len = DtlsServerV.open_app_args.out_len;

    DtlsServerV.ok = EMBED_FALSE;
    DtlsServerV.n = 0;
    DtlsAppRead *const side = rec_len != 0u ? app_read_for(c, rec[0]) : EMBED_NULL;
    if (side == EMBED_NULL || c->close_due)
    {
        return;
    }
    const embed_word whole = ciphertext_record_len(c, rec, rec_len);
    DtlsServerV.n = (int)whole; // explicit cast: a datagram has fewer than 65536 octets
    if (whole == 0u)
    {
        return;
    }
    DtlsCiphertext info;
    const embed_u64 next = side->replay.seeded ? side->replay.highest + 1 : 0;
    if (!DtlsRecord.unprotect(work, &side->keys, next, rec, whole, out, out_cap, &info,
                              c->cid_negotiated ? c->local_cid : EMBED_NULL, c->cid_negotiated ? c->local_cid_len : 0))
    {
        // Sec 4.5.3: a new key before the limit, and an end of the connection at the limit
        side->failed++;
        if (side->failed == DTLS_KEY_FAILED_MAX / 2u)
        {
            c->update_due = EMBED_TRUE;
            c->update_asks = EMBED_TRUE;
        }
        if (side->failed > DTLS_KEY_FAILED_MAX)
        {
            (void)fail(c, 0u);
        }
        return;
    }
    if (!DtlsRecord.replay_check(work, &side->replay, info.seq))
    {
        return; // replay or too old
    }
    // RFC 9146 sec 6: a record is newer in both its epoch and its number
    c->newest += (info.epoch == c->read_epoch && (!side->replay.seeded || info.seq > side->replay.highest)) ? 1u : 0u;
    DtlsRecord.replay_mark(work, &side->replay, info.seq);
    switch (info.content_type)
    {
    case PROTOCORE_DTLS_CT_APPLICATION_DATA:
        *out_len = info.pt_len;
        DtlsServerV.ok = EMBED_TRUE;
        break;
    case PROTOCORE_DTLS_CT_HANDSHAKE:
        post_handshake_take(work, c, out, &info);
        break;
    case PROTOCORE_DTLS_CT_ACK:
        post_ack_take(work, c, out, info.pt_len);
        break;
    case PROTOCORE_DTLS_CT_ALERT:
        app_alert_take(c, out, info.pt_len);
        break;
    default:
        break; // sec 4.5.2: the code drops it
    }
}

void protocore_dtls_server_is_app(const embed_u8 *work)
{
    (void)work;
    DtlsServerV.ok = (embed_bool)(app_read_place(DtlsServerV.is_app_args.c, DtlsServerV.is_app_args.first) >= 0);
}

// Write the alert of a connection that failed (RFC 8446 sec 6.2), under the newest keys that the client has.
static embed_word alert_put(const embed_u8 *work, DtlsConn *c, embed_u8 *out, embed_word out_cap)
{
    c->alert_due = EMBED_FALSE;
    c->msgbuf[0] = ALERT_LEVEL_FATAL;
    c->msgbuf[1] = c->alert;
    if (c->hs_done && c->app_write.ready)
    {
        return app_put(work, c, PROTOCORE_DTLS_CT_ALERT, c->msgbuf, 2u, out, out_cap);
    }
    if (c->tx_seq_ep2 != 0u)
    {
        return ep2_put(work, c, PROTOCORE_DTLS_CT_ALERT, c->msgbuf, 2u, out, out_cap);
    }
    return DtlsRecord.plaintext_build(work, PROTOCORE_DTLS_CT_ALERT, 0, c->tx_seq_ep0++, c->msgbuf, 2u, out, out_cap);
}

void protocore_dtls_server_control(const embed_u8 *work)
{
    DtlsConn *const c = DtlsServerV.control_args.c;
    embed_u8 *const out = DtlsServerV.control_args.out;
    const embed_word out_cap = datagram_room(c, DtlsServerV.control_args.out_cap);
    embed_word n = 0u;
    if (c->state != DTLS_CONN_STATE_DONE)
    {
        const embed_word failed = c->alert_due ? alert_put(work, c, out, out_cap) : 0u;
        const embed_word flight = c->state == DTLS_CONN_STATE_FAILED ? 0u : flight_put(work, c, out, out_cap);
        DtlsServerV.n = (int)(failed + flight); // explicit cast: one of the two is 0, and out_cap bounds the other
        return;
    }
    if (c->ack_due)
    {
        n = ack_put(work, c, &c->ack_rn, out, out_cap);
        c->ack_due = (embed_bool)(n == 0u);
    }
    if (c->close_due)
    {
        static const embed_u8 CLOSE[2] = {1u, 0u}; // warning(1), close_notify(0)
        n += app_put(work, c, PROTOCORE_DTLS_CT_ALERT, CLOSE, EMBED_SIZEOF(CLOSE), out + n, out_cap - n);
        (void)fail(c, 0u);
    }
    else if (!c->awaiting_reply && (c->cid_due || (c->update_due && c->app_write.epoch < DTLS_EPOCH_MAX)))
    {
        n += post_begin(work, c, out + n, out_cap - n); // the answer to a request goes ahead of a KeyUpdate
    }
    DtlsServerV.n = (int)n; // explicit cast: out_cap bounds the records
}

// RFC 9147 sec 11: "DTLS implementations MUST NOT update the address they send to in response to packets from a
// different address unless they first perform some reachability test". A message behind the handshake is that test,
// because the client must acknowledge it, and the ACK has its record number. With no message in flight, a KeyUpdate
// starts.
void protocore_dtls_server_probe(const embed_u8 *work)
{
    DtlsConn *const c = DtlsServerV.probe_args.c;
    embed_u8 *const out = DtlsServerV.probe_args.out;
    const embed_word out_cap = datagram_room(c, DtlsServerV.probe_args.out_cap);
    DtlsServerV.n = 0;
    if (c->state != DTLS_CONN_STATE_DONE || c->app_write.epoch >= DTLS_EPOCH_MAX)
    {
        return;
    }
    embed_word n = 0u;
    if (!c->awaiting_reply)
    {
        c->update_due = EMBED_TRUE;
        n = post_begin(work, c, out, out_cap);
    }
    else if (c->retransmits < PROTOCORE_DTLS_MAX_RETRANSMITS)
    {
        c->retransmits++; // one more copy. The timer stays, because it is for the address of the connection
        n = post_put(work, c, out, out_cap);
    }
    c->probe_copies |= n != 0u ? 1u << c->retransmits : 0u;
    DtlsServerV.n = (int)n; // explicit cast: out_cap bounds the record
}

void protocore_dtls_server_seal_app(const embed_u8 *work)
{
    DtlsConn *c = DtlsServerV.seal_app_args.c;
    const embed_u8 *data = DtlsServerV.seal_app_args.data;
    embed_word len = DtlsServerV.seal_app_args.len;
    embed_u8 *out = DtlsServerV.seal_app_args.out;
    embed_word out_cap = DtlsServerV.seal_app_args.out_cap;

    DtlsServerV.established_args.c = c;
    protocore_dtls_server_established(work);
    if (!DtlsServerV.ok)
    {
        DtlsServerV.n = 0;
        return;
    }
    // Sec 4.5.3: a new key before the limit, and no record past the limit
    if (c->tx_seq_app >= DTLS_KEY_RECORDS_MAX)
    {
        DtlsServerV.n = 0;
        return;
    }
    c->update_due = (embed_bool)(c->update_due || c->tx_seq_app == DTLS_KEY_RECORDS_MAX / 2u);
    // Explicit cast narrows the record length, which protect holds at out_cap, as the handshake path does
    DtlsServerV.n = (int)app_put(work, c, PROTOCORE_DTLS_CT_APPLICATION_DATA, data, len, out, out_cap);
}

/** @brief The operands and the outcome. */
DtlsServerVars DtlsServerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS
