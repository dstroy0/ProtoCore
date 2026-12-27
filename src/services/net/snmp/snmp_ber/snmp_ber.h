// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file snmp_ber.h
 * @brief The SNMP serialization: ASN.1 Basic Encoding Rules over a caller buffer.
 *
 * RFC 3417 sec 3.1: each instance of a message goes onto a single UDP over IPv4 datagram, in the BER encoding. Section
 * 8 specifies the algorithm. The encoding rules themselves are not an IETF RFC. They are ITU-T Recommendation X.690
 * (ISO/IEC 8825-1), which RFC 3417 cites as [BER].
 *
 * RFC 3417 sec 8 states the two limits of this codec. Item (1): the length field uses only the definite form; the RFC
 * forbids the indefinite form. With the definite-long form, more than the minimum number of length octets is
 * permissible. Thus a constructed type opens with a reserved 3-octet definite-long length, and its close patches that
 * length. No value goes into a buffer, and no octet moves.
 *
 * Item (2): simple types use the primitive encoding, and only SEQUENCE uses the constructed form.
 *
 * The tags cover exactly what SNMP puts on the wire. They are the ASN.1 simple types, and the SMIv2 application-wide
 * types (RFC 2578 sec 7.1.5 through 7.1.10). They are also the exception markers of a variable binding, and the
 * context-specific PDU tags of the RFC 3416 sec 3 ASN.1.
 *
 * Encoder and decoder both run over caller-provided fixed buffers. Thus the module holds nothing
 * between calls and is unit-testable with no network stack under it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_SNMP_BER_H
#define PROTOCORE_SNMP_BER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_SNMP

EMBED_BEGIN_DECLS

/** @brief The identifier octets SNMP puts on the wire. */
EMBED_ENUM_BYTE(SnmpTag,
                // ASN.1 simple types, encoded primitive (RFC 3417 sec 8 item 2).
                SNMP_TAG_BER_INTEGER = 0x02, SNMP_TAG_BER_OCTET_STRING = 0x04, SNMP_TAG_BER_NULL = 0x05,
                SNMP_TAG_BER_OID = 0x06, SNMP_TAG_BER_SEQUENCE = 0x30,
                // SMIv2 application-wide types (RFC 2578 sec 7.1.5 through 7.1.10).
                SNMP_TAG_SNMP_IPADDRESS = 0x40, SNMP_TAG_SNMP_COUNTER32 = 0x41, SNMP_TAG_SNMP_GAUGE32 = 0x42,
                SNMP_TAG_SNMP_TIMETICKS = 0x43, SNMP_TAG_SNMP_OPAQUE = 0x44, SNMP_TAG_SNMP_COUNTER64 = 0x46,
                // VarBind CHOICE exception markers (RFC 3416 sec 3; used per sec 4.2.1 and sec 4.2.2).
                SNMP_TAG_SNMP_NO_SUCH_OBJECT = 0x80, SNMP_TAG_SNMP_NO_SUCH_INSTANCE = 0x81,
                SNMP_TAG_SNMP_END_OF_MIB_VIEW = 0x82,
                // PDU tags, context-specific constructed (RFC 3416 sec 3).
                SNMP_TAG_SNMP_PDU_GET = 0xA0,      ///< GetRequest-PDU ::= [0] IMPLICIT PDU
                SNMP_TAG_SNMP_PDU_GETNEXT = 0xA1,  ///< GetNextRequest-PDU ::= [1] IMPLICIT PDU
                SNMP_TAG_SNMP_PDU_RESPONSE = 0xA2, ///< Response-PDU ::= [2] IMPLICIT PDU
                SNMP_TAG_SNMP_PDU_SET = 0xA3,      ///< SetRequest-PDU ::= [3] IMPLICIT PDU
                SNMP_TAG_SNMP_PDU_GETBULK = 0xA5,  ///< GetBulkRequest-PDU ::= [5] IMPLICIT BulkPDU
                SNMP_TAG_SNMP_PDU_INFORM = 0xA6,   ///< InformRequest-PDU ::= [6] IMPLICIT PDU
                SNMP_TAG_SNMP_PDU_TRAPV2 = 0xA7,   ///< SNMPv2-Trap-PDU ::= [7] IMPLICIT PDU
                SNMP_TAG_SNMP_PDU_REPORT = 0xA8,   ///< Report-PDU ::= [8] IMPLICIT PDU
);

/**
 * @brief An encoder's cursor: the caller buffer, the count written, and whether it still fits.
 *
 * The cursor is the caller's. Thus several encodings can be open at once (a PDU into one buffer, while the frame of the
 * message that carries it goes into another).
 */
typedef struct BerEnc
{
    embed_u8 *buf;  ///< the buffer that takes the octets
    embed_word cap; ///< how many it holds
    embed_word len; ///< the count written
    embed_bool ok;  ///< no write ran past cap
} BerEnc;

/** @brief A decoder's cursor: the octets that the read takes, and how far the read walked. */
typedef struct
{
    const embed_u8 *buf; ///< the octets that the read takes
    embed_word len;      ///< how many
    embed_word pos;      ///< the next octet a read takes
    embed_bool ok;       ///< no read ran past len
} BerDec;

/** @brief The caller buffer a codec runs over. */
typedef struct
{
    embed_u8 *out;      ///< where an encoder writes its octets
    const embed_u8 *in; ///< the octets a decoder reads
    embed_word cap;     ///< octets available at @c out, or in @c in
} SnmpBerBufArgs;

/** @brief The TLV a write carries: its identifier octet and the value under it. */
typedef struct
{
    embed_u8 tag;          ///< the identifier octet the write emits
    long ival;             ///< the INTEGER value
    embed_u64 uval;        ///< the non-negative application-type value (RFC 2578 sec 7.1.6 through 7.1.10)
    const embed_u8 *bytes; ///< OCTET STRING octets, or pre-encoded octets a raw append copies
    embed_word len;        ///< how many
    const embed_u32 *arcs; ///< the OBJECT IDENTIFIER subidentifiers
    embed_word arc_count;  ///< how many, at least 2
    embed_word token;      ///< in: the constructed type a close back-patches; out: the one an open reserved
} SnmpBerTlvArgs;

/** @brief Where a read lands what it took. */
typedef struct
{
    embed_u32 *arc_out; ///< where an OBJECT IDENTIFIER read lands its subidentifiers
    embed_word arc_cap; ///< how many that holds, at least 2
    embed_word skip;    ///< value octets a skip steps over
} SnmpBerReadArgs;

/**
 * @brief The SNMP serialization (RFC 3417 sec 8, over ITU-T X.690).
 *
 * A caller binds a cursor with an init, and sets the members a call takes. It invokes the call through ::SnmpBer, and
 * reads the outcome off the same handle. The nest is explicit: an open reports the token that its close needs. Thus the
 * caller keeps it while the inner types go in.
 *
 * No storage member: both cursors are the caller's and every call reads or writes only through
 * them. Thus the module keeps nothing between calls.
 *
 * @var SnmpBerVars::enc
 *                             the encoder cursor a write acts on
 * @var SnmpBerVars::dec
 *                             the decoder cursor a read acts on
 * @var SnmpBerVars::buf
 *                             the caller buffer an init binds a cursor to
 * @var SnmpBerVars::tlv
 *                             the identifier octet and value a write carries
 * @var SnmpBerVars::read_args
 *                              where a read lands what it took
 * @var SnmpBerVars::ok
 *                             a call's true/false outcome: the cursor still fits its buffer
 * @var SnmpBerVars::tag
 *                             the identifier octet a header read took
 * @var SnmpBerVars::vlen
 *                             the value length that header states, in octets
 * @var SnmpBerVars::ival
 *                             the value an INTEGER read took
 * @var SnmpBerVars::n
 *                             subidentifiers an OBJECT IDENTIFIER read landed
 * @var SnmpBerNs::enc_init
 *                                   bind an encoder cursor to @c buf.out for @c buf.cap octets
 * @var SnmpBerNs::put_integer
 *                                   write an INTEGER, two's complement, minimal
 * @var SnmpBerNs::put_uint
 *                                   write a non-negative value under @c tlv.tag, big-endian, minimal
 * @var SnmpBerNs::put_octet_string
 *                                   write @c tlv.bytes under @c tlv.tag
 * @var SnmpBerNs::put_null
 *                                   write EMBED_NULL, the value a GetRequest-PDU binding carries
 * @var SnmpBerNs::put_oid
 *                                   write an OBJECT IDENTIFIER from @c tlv.arcs
 * @var SnmpBerNs::put_tlv
 *                                   write one primitive TLV verbatim
 * @var SnmpBerNs::put_raw
 *                                   append already-encoded octets, no header of their own
 * @var SnmpBerNs::seq_begin
 *                                   open a constructed type, and reserve its definite-long length
 * @var SnmpBerNs::seq_end
 *                                   close it, and patch that length (RFC 3417 sec 8 item 1)
 * @var SnmpBerNs::dec_init
 *                                   bind a decoder cursor to @c buf.in for @c buf.cap octets
 * @var SnmpBerNs::read_header
 *                                   take a tag and length, and leave the cursor at the value
 * @var SnmpBerNs::read_integer
 *                                   take an INTEGER, sign-extended from its first octet
 * @var SnmpBerNs::read_oid
 *                                   take an OBJECT IDENTIFIER into @c read.arc_out
 * @var SnmpBerNs::skip
 *                                   step the cursor past @c read.skip value octets
 */
typedef struct
{
    BerEnc *enc;               ///< the encoder cursor every write names
    BerDec *dec;               ///< the decoder cursor every read names
    SnmpBerBufArgs buf;        ///< the caller buffer an init binds
    SnmpBerTlvArgs tlv;        ///< what a write carries
    SnmpBerReadArgs read_args; ///< where a read lands
    embed_bool ok;
    embed_u8 tag;
    embed_word vlen;
    long ival;
    embed_word n;
} SnmpBerVars;

/** @brief The operands and the outcome. */
extern SnmpBerVars SnmpBerV;

/** @brief The entries. */
typedef struct
{
    void (*const enc_init)(const embed_u8 *work);
    void (*const put_integer)(const embed_u8 *work);
    void (*const put_uint)(const embed_u8 *work);
    void (*const put_octet_string)(const embed_u8 *work);
    void (*const put_null)(const embed_u8 *work);
    void (*const put_oid)(const embed_u8 *work);
    void (*const put_tlv)(const embed_u8 *work);
    void (*const put_raw)(const embed_u8 *work);
    void (*const seq_begin)(const embed_u8 *work);
    void (*const seq_end)(const embed_u8 *work);
    void (*const dec_init)(const embed_u8 *work);
    void (*const read_header)(const embed_u8 *work);
    void (*const read_integer)(const embed_u8 *work);
    void (*const read_oid)(const embed_u8 *work);
    void (*const skip)(const embed_u8 *work);
} SnmpBerNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in SnmpBerV, or a region of the borrow at a fixed offset.
void protocore_snmp_ber_enc_init(const embed_u8 *work);
void protocore_snmp_ber_put_integer(const embed_u8 *work);
void protocore_snmp_ber_put_uint(const embed_u8 *work);
void protocore_snmp_ber_put_octet_string(const embed_u8 *work);
void protocore_snmp_ber_put_null(const embed_u8 *work);
void protocore_snmp_ber_put_oid(const embed_u8 *work);
void protocore_snmp_ber_put_raw(const embed_u8 *work);
void protocore_snmp_ber_seq_begin(const embed_u8 *work);
void protocore_snmp_ber_seq_end(const embed_u8 *work);
void protocore_snmp_ber_dec_init(const embed_u8 *work);
void protocore_snmp_ber_read_header(const embed_u8 *work);
void protocore_snmp_ber_read_integer(const embed_u8 *work);
void protocore_snmp_ber_read_oid(const embed_u8 *work);
void protocore_snmp_ber_skip(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SnmpBer.enc_init(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SnmpBerNs SnmpBer __attribute__((unused)) = {
    .enc_init = protocore_snmp_ber_enc_init,
    .put_integer = protocore_snmp_ber_put_integer,
    .put_uint = protocore_snmp_ber_put_uint,
    .put_octet_string = protocore_snmp_ber_put_octet_string,
    .put_null = protocore_snmp_ber_put_null,
    .put_oid = protocore_snmp_ber_put_oid,
    .put_tlv = protocore_snmp_ber_put_octet_string,
    .put_raw = protocore_snmp_ber_put_raw,
    .seq_begin = protocore_snmp_ber_seq_begin,
    .seq_end = protocore_snmp_ber_seq_end,
    .dec_init = protocore_snmp_ber_dec_init,
    .read_header = protocore_snmp_ber_read_header,
    .read_integer = protocore_snmp_ber_read_integer,
    .read_oid = protocore_snmp_ber_read_oid,
    .skip = protocore_snmp_ber_skip,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SNMP

#endif // PROTOCORE_SNMP_BER_H
