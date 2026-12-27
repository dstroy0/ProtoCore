// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ptp.h
 * @brief PTP / IEEE 1588-2008 (PTPv2) message codec + slave clock math (PROTOCORE_ENABLE_PTP).
 *
 * The Precision Time Protocol synchronizes clocks across a LAN to sub-microsecond accuracy by
 * exchanging timestamped messages. This codec builds and parses the PTPv2 wire format - the 34-octet
 * common header, the 10-octet (48-bit seconds + 32-bit nanoseconds) timestamp, the E2E Sync /
 * Delay_Req / Follow_Up / Delay_Resp / Announce messages, and the P2P peer-delay messages (Pdelay_Req /
 * Pdelay_Resp / Pdelay_Resp_Follow_Up, IEEE 1588-2008 §11.4) - and computes an ordinary-clock **slave**'s
 * offset-from-master and mean-path-delay from the four transfer timestamps (t1..t4), plus the P2P
 * meanLinkDelay. All multi-octet
 * fields are big-endian (network order), per IEEE 1588-2008 clause 13. Pure and host-tested; the UDP
 * transport (event port 319, general port 320, multicast 224.0.1.129) and the local timestamping are
 * the application's - see the Ptp example for the ordinary-clock slave that drives this codec.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_PTP_H
#define PROTOCORE_PTP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_PTP

EMBED_BEGIN_DECLS

// This module holds nothing between calls. Thus it carves no borrow and states none. An entry takes one all the same,
// and never reads it. Thus a caller calls each namespace in the tree in the same way.

/** @brief PTPv2 messageType values (low nibble of octet 0). */
enum protocore_ptp_msg_type
{
    PROTOCORE_PTP_SYNC = 0x0,
    PROTOCORE_PTP_PDELAY_REQ = 0x2,  ///< peer-delay request (P2P mechanism)
    PROTOCORE_PTP_PDELAY_RESP = 0x3, ///< peer-delay response (P2P mechanism)
    PROTOCORE_PTP_DELAY_REQ = 0x1,
    PROTOCORE_PTP_FOLLOW_UP = 0x8,
    PROTOCORE_PTP_DELAY_RESP = 0x9,
    PROTOCORE_PTP_PDELAY_RESP_FOLLOW_UP = 0xA, ///< peer-delay response follow-up (two-step P2P)
    PROTOCORE_PTP_ANNOUNCE = 0xB
};

#define PROTOCORE_PTP_HEADER_LEN 34     ///< common header length
#define PROTOCORE_PTP_TS_LEN 10         ///< on-wire timestamp length (6-octet seconds + 4-octet nanoseconds)
#define PROTOCORE_PTP_PDELAY_REQ_LEN 54 ///< header, originTimestamp, and the reserved field after it
#define PROTOCORE_PTP_EVENT_PORT 319    ///< UDP port for event messages (Sync, Delay_Req)
#define PROTOCORE_PTP_GENERAL_PORT 320  ///< UDP port for general messages (Follow_Up, Delay_Resp, Announce)

/** @brief A PTP timestamp: 48-bit seconds + 32-bit nanoseconds. */
typedef struct
{
    embed_u64 seconds;     ///< seconds (only the low 48 bits are on the wire)
    embed_u32 nanoseconds; ///< nanoseconds within the second (0 .. 999999999)
} protocore_ptp_timestamp;

/** @brief The 34-octet PTPv2 common header. */
typedef struct
{
    embed_u8 message_type;       ///< protocore_ptp_msg_type (octet 0 low nibble)
    embed_u8 transport_specific; ///< octet 0 high nibble (majorSdoId)
    embed_u8 version;            ///< PTP version (octet 1 low nibble); 2 for PTPv2
    embed_u16 message_length;    ///< total message length in octets
    embed_u8 domain;             ///< domainNumber
    embed_u16 flags;             ///< flagField
    embed_i64 correction;        ///< correctionField (nanoseconds scaled by 2^16)
    embed_u8 clock_identity[8];  ///< sourcePortIdentity clockIdentity
    embed_u16 port_number;       ///< sourcePortIdentity portNumber
    embed_u16 sequence_id;       ///< sequenceId
    embed_u8 control;            ///< controlField
    embed_i8 log_interval;       ///< logMessageInterval
} protocore_ptp_header;

/** @brief Parsed Delay_Resp body. */
typedef struct
{
    protocore_ptp_timestamp receive; ///< receiveTimestamp (t4, when the master got our Delay_Req)
    embed_u8 req_clock_id[8];        ///< requestingPortIdentity clockIdentity (echoes our clock id)
    embed_u16 req_port;              ///< requestingPortIdentity portNumber
} protocore_ptp_delay_resp;

/** @brief Parsed Pdelay_Resp / Pdelay_Resp_Follow_Up body (P2P peer-delay mechanism). */
typedef struct
{
    protocore_ptp_timestamp
        timestamp;            ///< Pdelay_Resp: requestReceiptTimestamp (t2); Follow_Up: responseOriginTimestamp (t3)
    embed_u8 req_clock_id[8]; ///< requestingPortIdentity clockIdentity (echoes the Pdelay_Req sender)
    embed_u16 req_port;       ///< requestingPortIdentity portNumber
} protocore_ptp_pdelay_resp;

/** @brief Parsed Announce body (the master's quality, for best-master selection / display). */
typedef struct
{
    protocore_ptp_timestamp origin; ///< originTimestamp
    embed_i16 utc_offset;           ///< currentUtcOffset (TAI - UTC, seconds)
    embed_u8 gm_priority1;          ///< grandmasterPriority1
    embed_u8 gm_clock_class;        ///< grandmasterClockQuality.clockClass
    embed_u8 gm_clock_accuracy;     ///< grandmasterClockQuality.clockAccuracy
    embed_u16 gm_variance;          ///< grandmasterClockQuality.offsetScaledLogVariance
    embed_u8 gm_priority2;          ///< grandmasterPriority2
    embed_u8 gm_identity[8];        ///< grandmasterIdentity
    embed_u16 steps_removed;        ///< stepsRemoved
    embed_u8 time_source;           ///< timeSource
} protocore_ptp_announce;

/** @brief Slave sync result: offset from master and mean path delay, in nanoseconds. */
typedef struct
{
    embed_i64 offset_ns; ///< offsetFromMaster (local - master); subtract to correct the local clock
    embed_i64 delay_ns;  ///< meanPathDelay
} protocore_ptp_sync;

/** @brief What ts_write takes: p, ts. */
typedef struct
{
    embed_u8 *p;
    const protocore_ptp_timestamp *ts;
} PtpTsWriteArgs;

/** @brief What ts_read takes: p, ts. */
typedef struct
{
    const embed_u8 *p;
    protocore_ptp_timestamp *ts;
} PtpTsReadArgs;

/** @brief What ts_to_ns takes: ts. */
typedef struct
{
    const protocore_ptp_timestamp *ts;
} PtpTsToNsArgs;

/** @brief What ts_from_ns takes: ns, ts. */
typedef struct
{
    embed_i64 ns;
    protocore_ptp_timestamp *ts;
} PtpTsFromNsArgs;

/** @brief What build_header takes: buf, cap, h, body_len. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    embed_u16 body_len;
} PtpBuildHeaderArgs;

/** @brief What parse_header takes: s, len, h. */
typedef struct
{
    const embed_u8 *s;
    embed_word len;
    protocore_ptp_header *h;
} PtpParseHeaderArgs;

/** @brief What build_sync takes: buf, cap, h, origin. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_timestamp *origin;
} PtpBuildSyncArgs;

/** @brief What build_delay_req takes: buf, cap, h, origin. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_timestamp *origin;
} PtpBuildDelayReqArgs;

/** @brief What build_follow_up takes: buf, cap, h, precise. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_timestamp *precise;
} PtpBuildFollowUpArgs;

/** @brief What build_delay_resp takes: buf, cap, h, recv, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_timestamp *recv;
    const embed_u8 *req_clock_id;
    embed_u16 req_port;
} PtpBuildDelayRespArgs;

/** @brief What build_announce takes: buf, cap, h, a. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_announce *a;
} PtpBuildAnnounceArgs;

/** @brief What build_pdelay_req takes: buf, cap, h, origin. */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_timestamp *origin;
} PtpBuildPdelayReqArgs;

/** @brief What build_pdelay_resp takes: buf, cap, h, recv, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_timestamp *recv;
    const embed_u8 *req_clock_id;
    embed_u16 req_port;
} PtpBuildPdelayRespArgs;

/** @brief What build_pdelay_resp_follow_up takes: buf, cap, h, ... */
typedef struct
{
    embed_u8 *buf;
    embed_word cap;
    const protocore_ptp_header *h;
    const protocore_ptp_timestamp *origin;
    const embed_u8 *req_clock_id;
    embed_u16 req_port;
} PtpBuildPdelayRespFollowUpArgs;

/** @brief What parse_timestamp_msg takes: s, len, h, ts. */
typedef struct
{
    const embed_u8 *s;
    embed_word len;
    protocore_ptp_header *h;
    protocore_ptp_timestamp *ts;
} PtpParseTimestampMsgArgs;

/** @brief What parse_delay_resp takes: s, len, h, out. */
typedef struct
{
    const embed_u8 *s;
    embed_word len;
    protocore_ptp_header *h;
    protocore_ptp_delay_resp *out;
} PtpParseDelayRespArgs;

/** @brief What parse_announce takes: s, len, h, out. */
typedef struct
{
    const embed_u8 *s;
    embed_word len;
    protocore_ptp_header *h;
    protocore_ptp_announce *out;
} PtpParseAnnounceArgs;

/** @brief What parse_pdelay_req takes: s, len, h, ts. */
typedef struct
{
    const embed_u8 *s;
    embed_word len;
    protocore_ptp_header *h;
    protocore_ptp_timestamp *ts;
} PtpParsePdelayReqArgs;

/** @brief What parse_pdelay_resp takes: s, len, h, out. */
typedef struct
{
    const embed_u8 *s;
    embed_word len;
    protocore_ptp_header *h;
    protocore_ptp_pdelay_resp *out;
} PtpParsePdelayRespArgs;

/** @brief What parse_pdelay_resp_follow_up takes: s, len, h, out. */
typedef struct
{
    const embed_u8 *s;
    embed_word len;
    protocore_ptp_header *h;
    protocore_ptp_pdelay_resp *out;
} PtpParsePdelayRespFollowUpArgs;

/** @brief What compute takes: t1, t2, t3, t4, out. */
typedef struct
{
    embed_i64 t1;
    embed_i64 t2;
    embed_i64 t3;
    embed_i64 t4;
    protocore_ptp_sync *out;
} PtpComputeArgs;

/** @brief What compute_link_delay takes: t1, t2, t3, t4. */
typedef struct
{
    embed_i64 t1;
    embed_i64 t2;
    embed_i64 t3;
    embed_i64 t4;
} PtpComputeLinkDelayArgs;

/**
 * @brief PTP / IEEE 1588-2008 (PTPv2) message codec + slave clock math (PROTOCORE_ENABLE_PTP).
 *
 * A caller sets the members a call takes, invokes it through ::Ptp with the bytes it runs
 * out of, and reads the outcome off the same handle.
 *
 * @code{.c}
 *   Ptp.ts_write_args.p = ...;
 *   Ptp.ts_write_args.ts = ...;
 *   Ptp.ts_write(work);
 * @endcode
 *
 * @var PtpVars::ts_write_args
 *                              what ts_write takes: p, ts
 * @var PtpVars::ts_read_args
 *                             what ts_read takes: p, ts
 * @var PtpVars::ts_to_ns_args
 *                              what ts_to_ns takes: ts
 * @var PtpVars::ts_from_ns_args
 *                                what ts_from_ns takes: ns, ts
 * @var PtpVars::build_header_args
 *                                  what build_header takes: buf, cap, h, body_len
 * @var PtpVars::parse_header_args
 *                                  what parse_header takes: s, len, h
 * @var PtpVars::build_sync_args
 *                                what build_sync takes: buf, cap, h, origin
 * @var PtpVars::build_delay_req_args
 *                                     what build_delay_req takes: buf, cap, h, origin
 * @var PtpVars::build_follow_up_args
 *                                     what build_follow_up takes: buf, cap, h, precise
 * @var PtpVars::build_delay_resp_args
 *                                      what build_delay_resp takes: buf, cap, h, recv,
 * @var PtpVars::build_announce_args
 *                                    what build_announce takes: buf, cap, h, a
 * @var PtpVars::build_pdelay_req_args
 *                                      what build_pdelay_req takes: buf, cap, h, origin
 * @var PtpVars::build_pdelay_resp_args
 *                                       what build_pdelay_resp takes: buf, cap, h, recv,
 * @var PtpVars::build_pdelay_resp_follow_up_args
 *                                                 what build_pdelay_resp_follow_up takes: buf, cap, h,
 * @var PtpVars::parse_timestamp_msg_args
 *                                         what parse_timestamp_msg takes: s, len, h, ts
 * @var PtpVars::parse_delay_resp_args
 *                                      what parse_delay_resp takes: s, len, h, out
 * @var PtpVars::parse_announce_args
 *                                    what parse_announce takes: s, len, h, out
 * @var PtpVars::parse_pdelay_req_args
 *                                      what parse_pdelay_req takes: s, len, h, ts
 * @var PtpVars::parse_pdelay_resp_args
 *                                       what parse_pdelay_resp takes: s, len, h, out
 * @var PtpVars::parse_pdelay_resp_follow_up_args
 *                                                 what parse_pdelay_resp_follow_up takes: s, len, h, out
 * @var PtpVars::compute_args
 *                             what compute takes: t1, t2, t3, t4, out
 * @var PtpVars::compute_link_delay_args
 *                                        what compute_link_delay takes: t1, t2, t3, t4
 * @var PtpVars::ok
 *                   a call's true/false outcome
 * @var PtpVars::value
 *                      the value a call reports
 * @var PtpVars::n
 *                  PROTOCORE_PTP_HEADER_LEN or 0 on overflow / bad args
 * @var PtpNs::ts_write
 *                       write ts to p as the 10-octet on-wire form (big-endian)
 * @var PtpNs::ts_read
 *                      read a 10-octet on-wire timestamp from p into ts
 * @var PtpNs::ts_to_ns
 *                       convert ts to signed nanoseconds since its epoch (fits current ...
 * @var PtpNs::ts_from_ns
 *                         convert signed-nanoseconds ns to a timestamp
 * @var PtpNs::build_header
 *                           build the 34-octet common header into buf, stamping messageLength = ...
 * @var PtpNs::parse_header
 *                           parse the common header from s (len octets). Returns false if too ...
 * @var PtpNs::build_sync
 *                         build a Sync (origin is the originTimestamp; 0 for a two-step Sync)
 * @var PtpNs::build_delay_req
 *                              build a Delay_Req (origin is the originTimestamp; usually 0)
 * @var PtpNs::build_follow_up
 *                              build a Follow_Up carrying the precise Sync egress time precise (t1)
 * @var PtpNs::build_delay_resp
 *                               build a Delay_Resp carrying t4 recv and the requester's port ...
 * @var PtpNs::build_announce
 *                             build an Announce from a - master mode: advertise this clock's ...
 * @var PtpNs::build_pdelay_req
 *                               build a Pdelay_Req (origin is the originTimestamp, usually 0; the ...
 * @var PtpNs::build_pdelay_resp
 *                                build a Pdelay_Resp carrying t2 recv (requestReceiptTimestamp) + ...
 * @var PtpNs::build_pdelay_resp_follow_up
 *                                          build a Pdelay_Resp_Follow_Up carrying t3 origin ...
 * @var PtpNs::parse_timestamp_msg
 *                                  parse a Sync / Delay_Req / Follow_Up message: fills h and its ...
 * @var PtpNs::parse_delay_resp
 *                               parse a Delay_Resp into h + out. Returns false on a short / ...
 * @var PtpNs::parse_announce
 *                             parse an Announce into h + out. Returns false on a short / ...
 * @var PtpNs::parse_pdelay_req
 *                               parse a Pdelay_Req into h + its originTimestamp ts. False on a ...
 * @var PtpNs::parse_pdelay_resp
 *                                parse a Pdelay_Resp into h + out (timestamp is t2). False on a ...
 * @var PtpNs::parse_pdelay_resp_follow_up
 *                                          parse a Pdelay_Resp_Follow_Up into h + out (timestamp is t3). False ...
 * @var PtpNs::compute
 *                      compute offsetFromMaster and meanPathDelay from the four PTP ...
 * @var PtpNs::compute_link_delay
 *                                 compute the meanLinkDelay for the P2P mechanism (IEEE 1588-2008 ...
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */
typedef struct
{
    PtpTsWriteArgs ts_write_args;
    PtpTsReadArgs ts_read_args;
    PtpTsToNsArgs ts_to_ns_args;
    PtpTsFromNsArgs ts_from_ns_args;
    PtpBuildHeaderArgs build_header_args;
    PtpParseHeaderArgs parse_header_args;
    PtpBuildSyncArgs build_sync_args;
    PtpBuildDelayReqArgs build_delay_req_args;
    PtpBuildFollowUpArgs build_follow_up_args;
    PtpBuildDelayRespArgs build_delay_resp_args;
    PtpBuildAnnounceArgs build_announce_args;
    PtpBuildPdelayReqArgs build_pdelay_req_args;
    PtpBuildPdelayRespArgs build_pdelay_resp_args;
    PtpBuildPdelayRespFollowUpArgs build_pdelay_resp_follow_up_args;
    PtpParseTimestampMsgArgs parse_timestamp_msg_args;
    PtpParseDelayRespArgs parse_delay_resp_args;
    PtpParseAnnounceArgs parse_announce_args;
    PtpParsePdelayReqArgs parse_pdelay_req_args;
    PtpParsePdelayRespArgs parse_pdelay_resp_args;
    PtpParsePdelayRespFollowUpArgs parse_pdelay_resp_follow_up_args;
    PtpComputeArgs compute_args;
    PtpComputeLinkDelayArgs compute_link_delay_args;
    embed_bool ok;
    embed_i64 value;
    embed_word n;
} PtpVars;

/** @brief The operands and the outcome. */
extern PtpVars PtpV;

/** @brief The entries. */
typedef struct
{
    void (*const ts_write)(const embed_u8 *work);
    void (*const ts_read)(const embed_u8 *work);
    void (*const ts_to_ns)(const embed_u8 *work);
    void (*const ts_from_ns)(const embed_u8 *work);
    void (*const build_header)(const embed_u8 *work);
    void (*const parse_header)(const embed_u8 *work);
    void (*const build_sync)(const embed_u8 *work);
    void (*const build_delay_req)(const embed_u8 *work);
    void (*const build_follow_up)(const embed_u8 *work);
    void (*const build_delay_resp)(const embed_u8 *work);
    void (*const build_announce)(const embed_u8 *work);
    void (*const build_pdelay_req)(const embed_u8 *work);
    void (*const build_pdelay_resp)(const embed_u8 *work);
    void (*const build_pdelay_resp_follow_up)(const embed_u8 *work);
    void (*const parse_timestamp_msg)(const embed_u8 *work);
    void (*const parse_delay_resp)(const embed_u8 *work);
    void (*const parse_announce)(const embed_u8 *work);
    void (*const parse_pdelay_req)(const embed_u8 *work);
    void (*const parse_pdelay_resp)(const embed_u8 *work);
    void (*const parse_pdelay_resp_follow_up)(const embed_u8 *work);
    void (*const compute)(const embed_u8 *work);
    void (*const compute_link_delay)(const embed_u8 *work);
} PtpNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in PtpV, or a region of the borrow at a fixed offset.
void protocore_ptp_ts_write(const embed_u8 *work);
void protocore_ptp_ts_read(const embed_u8 *work);
void protocore_ptp_ts_to_ns(const embed_u8 *work);
void protocore_ptp_ts_from_ns(const embed_u8 *work);
void protocore_ptp_build_header(const embed_u8 *work);
void protocore_ptp_parse_header(const embed_u8 *work);
void protocore_ptp_build_sync(const embed_u8 *work);
void protocore_ptp_build_delay_req(const embed_u8 *work);
void protocore_ptp_build_follow_up(const embed_u8 *work);
void protocore_ptp_build_delay_resp(const embed_u8 *work);
void protocore_ptp_build_announce(const embed_u8 *work);
void protocore_ptp_build_pdelay_req(const embed_u8 *work);
void protocore_ptp_build_pdelay_resp(const embed_u8 *work);
void protocore_ptp_build_pdelay_resp_follow_up(const embed_u8 *work);
void protocore_ptp_parse_timestamp_msg(const embed_u8 *work);
void protocore_ptp_parse_delay_resp(const embed_u8 *work);
void protocore_ptp_parse_announce(const embed_u8 *work);
void protocore_ptp_parse_pdelay_req(const embed_u8 *work);
void protocore_ptp_parse_pdelay_resp(const embed_u8 *work);
void protocore_ptp_parse_pdelay_resp_follow_up(const embed_u8 *work);
void protocore_ptp_compute(const embed_u8 *work);
void protocore_ptp_compute_link_delay(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `Ptp.ts_write(work)` resolves to a named function
// and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2 -flto
// included.
static const PtpNs Ptp __attribute__((unused)) = {
    .ts_write = protocore_ptp_ts_write,
    .ts_read = protocore_ptp_ts_read,
    .ts_to_ns = protocore_ptp_ts_to_ns,
    .ts_from_ns = protocore_ptp_ts_from_ns,
    .build_header = protocore_ptp_build_header,
    .parse_header = protocore_ptp_parse_header,
    .build_sync = protocore_ptp_build_sync,
    .build_delay_req = protocore_ptp_build_delay_req,
    .build_follow_up = protocore_ptp_build_follow_up,
    .build_delay_resp = protocore_ptp_build_delay_resp,
    .build_announce = protocore_ptp_build_announce,
    .build_pdelay_req = protocore_ptp_build_pdelay_req,
    .build_pdelay_resp = protocore_ptp_build_pdelay_resp,
    .build_pdelay_resp_follow_up = protocore_ptp_build_pdelay_resp_follow_up,
    .parse_timestamp_msg = protocore_ptp_parse_timestamp_msg,
    .parse_delay_resp = protocore_ptp_parse_delay_resp,
    .parse_announce = protocore_ptp_parse_announce,
    .parse_pdelay_req = protocore_ptp_parse_pdelay_req,
    .parse_pdelay_resp = protocore_ptp_parse_pdelay_resp,
    .parse_pdelay_resp_follow_up = protocore_ptp_parse_pdelay_resp_follow_up,
    .compute = protocore_ptp_compute,
    .compute_link_delay = protocore_ptp_compute_link_delay,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_PTP

#endif // PROTOCORE_PTP_H
