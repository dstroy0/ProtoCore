// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

// The largest CoAP message carried in one DTLS application record. RFC 7252 sec 4.6 puts a good
// upper bound at 1152 octets for the message where nothing is known about the headers. Thus a larger
// record is dropped and not fragmented here.
#define PROTOCORE_COAPS_MSG_CAP 1152
EMBED_STATIC_ASSERT(2u * (PROTOCORE_COAPS_MSG_CAP + PROTOCORE_CELL_COST) <= PROTOCORE_SECURE_WORK_COAPS,
                    "PROTOCORE_SECURE_WORK_COAPS must cover the request and the response of a record");

// RFC 9147 sec 4 Figure 3, the DTLSCiphertext unified header's first byte.
#define COAPS_UHDR_FIXED_MASK 0xE0u ///< the three high bits
#define COAPS_UHDR_FIXED 0x20u      ///< which are set to 001
#define COAPS_UHDR_EPOCH_MASK 0x03u ///< the two low bits, the low-order bits of the epoch
#define COAPS_EPOCH_APP 3u          ///< the epoch application data travels in

// Answer the CoAP message in one application record. The return is the length of the record in ns->dgram.out, or 0 for
// no answer. @p req and @p resp have room for PROTOCORE_COAPS_MSG_CAP octets.
static embed_i32 answer_record(const embed_u8 *work, embed_u8 *req, embed_u8 *resp)
{
    embed_word req_len = 0;
    DtlsServerV.open_app_args.c = CoapsV.conn;
    DtlsServerV.open_app_args.rec = CoapsV.dgram.data;
    DtlsServerV.open_app_args.rec_len = CoapsV.dgram.len;
    DtlsServerV.open_app_args.out = req;
    DtlsServerV.open_app_args.out_cap = PROTOCORE_COAPS_MSG_CAP;
    DtlsServerV.open_app_args.out_len = &req_len;
    DtlsServer.open_app(work);
    if (!DtlsServerV.ok)
    {
        return 0; // replayed, truncated, or not application data
    }
    // The handler of a resource can send on this server. Thus the call keeps the connection and the output here.
    DtlsConn *const conn = CoapsV.conn;
    embed_u8 *const out = CoapsV.dgram.out;
    const embed_word out_cap = CoapsV.dgram.out_cap;
    CoapV.msg.req = req;
    CoapV.msg.req_len = req_len;
    CoapV.msg.resp = resp;
    CoapV.msg.resp_cap = PROTOCORE_COAPS_MSG_CAP;
    Coap.process(protocore_coap_span());
    if (CoapV.n == 0)
    {
        return 0; // nothing to send, as for a Non-confirmable message the server does not answer
    }
    DtlsServerV.seal_app_args.c = conn;
    DtlsServerV.seal_app_args.data = resp;
    DtlsServerV.seal_app_args.len = CoapV.n;
    DtlsServerV.seal_app_args.out = out;
    DtlsServerV.seal_app_args.out_cap = out_cap;
    DtlsServer.seal_app(work);
    return (embed_i32)DtlsServerV.n; // explicit cast: a record is shorter than out_cap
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
    if (!c || !dgram || !out)
    {
        return;
    }

    DtlsServerV.established_args.c = c;
    DtlsServer.established(work);
    if (!DtlsServerV.ok)
    {
        DtlsServerV.process_args.c = c;
        DtlsServerV.process_args.dgram = dgram;
        DtlsServerV.process_args.len = len;
        DtlsServerV.process_args.out = out;
        DtlsServerV.process_args.out_cap = out_cap;
        DtlsServer.process(work);
        CoapsV.i32 = DtlsServerV.n; // still handshaking, or -1 fatal
        return;
    }

    // Established. Application data is an epoch-3 DTLSCiphertext record (RFC 9147 sec 4); anything
    // else is a handshake record and goes back to the state machine to be re-acknowledged.
    if (len >= 1 && (dgram[0] & COAPS_UHDR_FIXED_MASK) == COAPS_UHDR_FIXED &&
        (dgram[0] & COAPS_UHDR_EPOCH_MASK) == COAPS_EPOCH_APP)
    {
        // The messages of a secured channel are in the secure pool, whose release wipes them. With no room for them,
        // the record gets no answer, and the client sends its message again.
        const MaxSecurityGuard *const guard = protocore_secure_guard();
        embed_u8 *const req = (embed_u8 *)guard->temporary_buf_alloc(PROTOCORE_COAPS_MSG_CAP, protocore_secure_owner());
        embed_u8 *const resp =
            (embed_u8 *)guard->temporary_buf_alloc(PROTOCORE_COAPS_MSG_CAP, protocore_secure_owner());
        if (req && resp)
        {
            CoapsV.i32 = answer_record(work, req, resp);
        }
        guard->buf_release(resp, protocore_secure_owner());
        guard->buf_release(req, protocore_secure_owner());
        return;
    }
    DtlsServerV.process_args.c = c;
    DtlsServerV.process_args.dgram = dgram;
    DtlsServerV.process_args.len = len;
    DtlsServerV.process_args.out = out;
    DtlsServerV.process_args.out_cap = out_cap;
    DtlsServer.process(work);
    CoapsV.i32 = DtlsServerV.n;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
CoapsVars CoapsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS && PROTOCORE_ENABLE_COAP
