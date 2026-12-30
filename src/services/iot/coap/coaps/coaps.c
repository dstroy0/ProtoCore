// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file coaps.c
 * @brief CoAP over DTLS (RFC 7252 sec 9): the bridge and its one owner. See coaps.h.
 */

#include "services/iot/coap/coaps/coaps.h"

#if PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP

#include "server/core/worker/worker.h"   // the secure pool: the request and the response of a record
#include "services/iot/coap/coap/coap.h" // Coap.process: the CoAP message inside an application record

EMBED_BEGIN_DECLS

// The largest CoAP message in one DTLS application record. RFC 7252 sec 4.6 has 1152 octets as a good upper bound for
// a message when the sender does not know the headers. The server drops a larger record.
#define PROTOCORE_COAPS_MSG_CAP 1152
EMBED_STATIC_ASSERT(2u * (PROTOCORE_COAPS_MSG_CAP + PROTOCORE_CELL_COST) <= PROTOCORE_SECURE_WORK_DTLS,
                    "PROTOCORE_SECURE_WORK_DTLS must cover the request and the response of a record");

// The largest record that an answer makes: the CoAP message, its content type, and what the record layer adds
#define COAPS_RECORD_ROOM (PROTOCORE_COAPS_MSG_CAP + 1u + PROTOCORE_DTLS_REC_OVERHEAD_MAX)
EMBED_STATIC_ASSERT(COAPS_RECORD_ROOM <= PROTOCORE_DTLS_PMTU_DEFAULT, "one answer fits one datagram of the path");

// One datagram, and what the server puts in the datagram that answers it. The handler of a resource can send on this
// server. Thus the walk of the records keeps its own copy of these.
typedef struct
{
    DtlsConn *conn;
    const embed_u8 *data;
    embed_word len;
    embed_u8 *out;
    embed_word out_cap;
    embed_word used; ///< the octets of the answer so far
} CoapsTurn;

// Take the application record at @p at. First goes what the DTLS connection owes, and then the answer to the CoAP
// message. The result is the length of the record, or 0 for one that has no length. @p req and @p resp have room for
// PROTOCORE_COAPS_MSG_CAP octets.
static embed_word record_answer(const embed_u8 *work, CoapsTurn *turn, embed_word at, embed_u8 *req, embed_u8 *resp)
{
    embed_word req_len = 0;
    DtlsServerV.open_app_args.c = turn->conn;
    DtlsServerV.open_app_args.rec = turn->data + at;
    DtlsServerV.open_app_args.rec_len = turn->len - at;
    DtlsServerV.open_app_args.out = req;
    DtlsServerV.open_app_args.out_cap = PROTOCORE_COAPS_MSG_CAP;
    DtlsServerV.open_app_args.out_len = &req_len;
    DtlsServer.open_app(work);
    const embed_word whole = (embed_word)DtlsServerV.n; // explicit cast: the length is 0 or more
    const embed_bool is_data = DtlsServerV.ok;
    if (is_data)
    {
        CoapV.msg.req = req;
        CoapV.msg.req_len = req_len;
        CoapV.msg.resp = resp;
        CoapV.msg.resp_cap = PROTOCORE_COAPS_MSG_CAP;
        Coap.process(protocore_coap_span());
        if (CoapV.n != 0) // 0: nothing to send, as for a Non-confirmable message the server does not answer
        {
            DtlsServerV.seal_app_args.c = turn->conn;
            DtlsServerV.seal_app_args.data = resp;
            DtlsServerV.seal_app_args.len = CoapV.n;
            DtlsServerV.seal_app_args.out = turn->out + turn->used;
            DtlsServerV.seal_app_args.out_cap = turn->out_cap - turn->used;
            DtlsServer.seal_app(work);
            turn->used += (embed_word)DtlsServerV.n; // explicit cast: a record is shorter than out_cap
        }
    }
    DtlsServerV.control_args.c = turn->conn;
    DtlsServerV.control_args.out = turn->out + turn->used;
    DtlsServerV.control_args.out_cap = turn->out_cap - turn->used;
    DtlsServer.control(work);
    turn->used += (embed_word)DtlsServerV.n; // explicit cast: the records are shorter than out_cap
    return whole;
}

// If the record that starts with @p first belongs to an application epoch of the connection.
static embed_bool is_app_record(const embed_u8 *work, const DtlsConn *conn, embed_u8 first)
{
    DtlsServerV.is_app_args.c = conn;
    DtlsServerV.is_app_args.first = first;
    DtlsServer.is_app(work);
    return DtlsServerV.ok;
}

// Turn one datagram for the connection in ns->conn.
void protocore_coaps_process(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = CoapsV.conn;
    const embed_u8 *dgram = CoapsV.dgram.data;
    const embed_word len = CoapsV.dgram.len;
    embed_u8 *out = CoapsV.dgram.out;
    const embed_word out_cap = CoapsV.dgram.out_cap;

    CoapsV.i32 = 0;
    CoapsV.dgram.taken = len;
    if (!c || !dgram || !out)
    {
        return;
    }

    // A datagram can have more than one record (RFC 9147 sec 4.3). The records of the application epochs come first,
    // and the handshake takes what is behind them.
    CoapsTurn turn = {.conn = c, .data = dgram, .len = len, .out = out, .out_cap = out_cap, .used = 0u};
    embed_word at = 0u;
    if (len != 0u && is_app_record(work, c, dgram[0]))
    {
        // The messages of a secured channel are in the secure pool, whose release wipes them. With no room for them,
        // the record gets no answer, and the client sends its message again.
        const MaxSecurityGuard *const guard = protocore_secure_guard();
        embed_u8 *const req = (embed_u8 *)guard->temporary_buf_alloc(PROTOCORE_COAPS_MSG_CAP, protocore_secure_owner());
        embed_u8 *const resp =
            (embed_u8 *)guard->temporary_buf_alloc(PROTOCORE_COAPS_MSG_CAP, protocore_secure_owner());
        embed_word taken = (req && resp) ? 1u : 0u;
        // Each answer has room in the outbound datagram, or its request waits for the next one.
        while (taken != 0u && at < len && is_app_record(work, c, dgram[at]) &&
               (at == 0u || out_cap - turn.used >= COAPS_RECORD_ROOM))
        {
            taken = record_answer(work, &turn, at, req, resp);
            at += taken;
        }
        guard->buf_release(resp, protocore_secure_owner());
        guard->buf_release(req, protocore_secure_owner());
        if (taken == 0u)
        {
            at = len; // no room, or a record with no whole header: the rest has no place to start
        }
    }
    if (at < len && turn.used == 0u && !is_app_record(work, c, dgram[at]))
    {
        DtlsServerV.process_args.c = c;
        DtlsServerV.process_args.dgram = dgram + at;
        DtlsServerV.process_args.len = len - at;
        DtlsServerV.process_args.out = out + turn.used;
        DtlsServerV.process_args.out_cap = out_cap - turn.used;
        DtlsServer.process(work);
        if (DtlsServerV.n < 0)
        {
            CoapsV.i32 = -1; // the handshake failed, or the connection ended before
            return;
        }
        turn.used += (embed_word)DtlsServerV.n; // explicit cast: the records are shorter than out_cap
        at = len;
    }
    CoapsV.dgram.taken = at;
    CoapsV.i32 = (embed_i32)turn.used; // explicit cast: a datagram has fewer than 65536 octets
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
CoapsVars CoapsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP
