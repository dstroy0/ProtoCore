// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mms.c
 * @brief IEC 61850 MMS PDU codec (see mms.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_MMS

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "services/energy/mms/mms.h"

EMBED_BEGIN_DECLS

// The BER tags inside a Read request, from the outside in, and the tag of the values of a Read response.
#define MMS_TAG_VARIABLE_ACCESS 0xA1 // variableAccessSpecification [1]
#define MMS_TAG_LIST_OF_VARIABLE 0xA0
#define MMS_TAG_SEQUENCE 0x30
#define MMS_TAG_OBJECT_NAME 0xA0
#define MMS_TAG_VISIBLE_STRING 0x1A
#define MMS_TAG_LIST_OF_ACCESS_RESULT 0xA1

// The longest item name that a request takes.
#define MMS_NAME_MAX 128u

// The longest Data of a response. A length field has two octets at most. Thus the contents of the PDU stay at 65535
// octets. They are the Data, the heads of two elements around it (four octets each), and an invokeID of seven octets.
#define MMS_DATA_MAX (0xFFFFu - 2u * 4u - 7u)

// The octets of a whole BER element: its tag, its length field and its contents (X.690 sec 8.1.3).
static embed_word element_size(embed_word contents)
{
    if (contents < 0x80u)
    {
        return 2u + contents;
    }
    return (contents < 0x100u ? 3u : 4u) + contents;
}

// Write the tag and the length field of an element. Returns the octets that it wrote.
static embed_word put_head(embed_u8 *p, embed_u8 tag, embed_word contents)
{
    p[0] = tag;
    if (contents < 0x80u)
    {
        p[1] = (embed_u8)contents;
        return 2u;
    }
    if (contents < 0x100u)
    {
        p[1] = 0x81;
        p[2] = (embed_u8)contents;
        return 3u;
    }
    p[1] = 0x82;
    p[2] = (embed_u8)(contents >> 8); // the high octet of two
    p[3] = (embed_u8)contents;        // the low octet of two
    return 4u;
}

// The octets of an INTEGER with the value v: the fewest that keep the sign bit clear (X.690 sec 8.3.2).
static embed_word integer_size(embed_u32 v)
{
    embed_word n = 1;
    while (n < 5u && (v >> (8u * n - 1u)) != 0u)
    {
        n++;
    }
    return n;
}

// Write the outer head of a confirmed PDU and its invokeID, for a service element of `service` octets. Returns the
// octets that it wrote, or 0 when the whole PDU does not fit.
static embed_word put_pdu(embed_u8 *out, embed_word cap, embed_u8 tag, embed_u32 invoke_id, embed_word service)
{
    const embed_word id_len = integer_size(invoke_id);
    const embed_word contents = element_size(id_len) + service;
    if (element_size(contents) > cap)
    {
        return 0;
    }
    embed_word at = put_head(out, tag, contents);
    at += put_head(out + at, MMS_TAG_INVOKE_ID, id_len);
    for (embed_word i = id_len; i > 0u; i--)
    {
        // The fifth octet is the sign, and it is 0.
        out[at++] = (i == 5u) ? 0u : (embed_u8)(invoke_id >> (8u * (i - 1u)));
    }
    return at;
}

embed_word protocore_mms_read_request(embed_u32 invoke_id, const char *item_name, embed_u8 *out, embed_word cap)
{
    if (!out || !item_name)
    {
        return 0;
    }
    const embed_word name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = item_name, .cap = MMS_NAME_MAX + 1);
    if (name_len > MMS_NAME_MAX)
    {
        return 0;
    }
    // The contents of each element, from the inside out.
    const embed_word object_name = element_size(name_len);
    const embed_word specification = element_size(object_name);
    const embed_word list = element_size(specification);
    const embed_word access = element_size(list);
    const embed_word read = element_size(access);

    embed_word at = put_pdu(out, cap, MMS_PDU_CONFIRMED_REQUEST, invoke_id, element_size(read));
    if (at == 0)
    {
        return 0;
    }
    at += put_head(out + at, MMS_SERVICE_READ, read);
    at += put_head(out + at, MMS_TAG_VARIABLE_ACCESS, access);
    at += put_head(out + at, MMS_TAG_LIST_OF_VARIABLE, list);
    at += put_head(out + at, MMS_TAG_SEQUENCE, specification);
    at += put_head(out + at, MMS_TAG_OBJECT_NAME, object_name);
    at += put_head(out + at, MMS_TAG_VISIBLE_STRING, name_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at, .src = item_name, .bytes = name_len);
    return at + name_len;
}

embed_word protocore_mms_read_response(embed_u32 invoke_id, const embed_u8 *data, embed_word data_len, embed_u8 *out,
                                       embed_word cap)
{
    if (!out || (data_len && !data) || data_len > MMS_DATA_MAX)
    {
        return 0;
    }
    const embed_word read = element_size(data_len);
    embed_word at = put_pdu(out, cap, MMS_PDU_CONFIRMED_RESPONSE, invoke_id, element_size(read));
    if (at == 0)
    {
        return 0;
    }
    at += put_head(out + at, MMS_SERVICE_READ, read);
    at += put_head(out + at, MMS_TAG_LIST_OF_ACCESS_RESULT, data_len);
    if (data_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at, .src = data, .bytes = data_len);
    }
    return at + data_len;
}

// Decode a BER definite length at pdu[at]. Sets *value and *hdr (octets the length field spans: 1 for
// short form, 1+nb for long form). Returns false for an out-of-bounds field or an unsupported long form
// (nb outside 1..2). Only short/2-byte lengths occur in the PDUs this codec accepts.
static embed_bool protocore_ber_len(const embed_u8 *pdu, embed_word len, embed_word at, embed_word *value,
                                    embed_word *hdr)
{
    if (at >= len)
    {
        return EMBED_FALSE;
    }
    embed_word v = pdu[at];
    if (v & 0x80)
    {
        embed_word nb = v & 0x7F;
        if (nb == 0 || nb > 2 || at + 1 + nb > len)
        {
            return EMBED_FALSE;
        }
        v = 0;
        for (embed_word i = 0; i < nb; i++)
        {
            v = (v << 8) | pdu[at + 1 + i];
        }
        *hdr = 1 + nb;
    }
    else
    {
        *hdr = 1;
    }
    *value = v;
    return EMBED_TRUE;
}

embed_bool protocore_mms_parse(const embed_u8 *pdu, embed_word len, MmsPdu *out)
{
    if (!pdu || !out || len < 2)
    {
        return EMBED_FALSE;
    }
    out->pdu_tag = pdu[0];
    if (out->pdu_tag != MMS_PDU_CONFIRMED_REQUEST && out->pdu_tag != MMS_PDU_CONFIRMED_RESPONSE &&
        out->pdu_tag != MMS_PDU_CONFIRMED_ERROR)
    {
        return EMBED_FALSE;
    }
    // Decode the outer length.
    embed_word off = 1;
    embed_word body_len = 0;
    embed_word lhdr = 0;
    if (!protocore_ber_len(pdu, len, off, &body_len, &lhdr))
    {
        return EMBED_FALSE;
    }
    off += lhdr;
    if (off + body_len > len)
    {
        return EMBED_FALSE;
    }
    // The end of the PDU. Each element inside it ends there or before, whatever the buffer has behind it.
    const embed_word end = off + body_len;

    // First inner element must be the invokeID INTEGER.
    if (off + 2 > end || pdu[off] != MMS_TAG_INVOKE_ID)
    {
        return EMBED_FALSE;
    }
    // An invokeID is an Unsigned32, and the contents of a BER INTEGER have a sign. Thus a value at or above
    // 0x80000000 carries a leading 0x00 sign octet and spans 5. X.690 sec 8.3.1 forbids an empty
    // contents field, and a 5th octet that is not that sign pad does not fit an Unsigned32.
    embed_word idlen = pdu[off + 1];
    if (idlen == 0 || idlen > 5 || off + 2 + idlen > end)
    {
        return EMBED_FALSE;
    }
    if (idlen == 5 && pdu[off + 2] != 0x00)
    {
        return EMBED_FALSE;
    }
    embed_u32 id = 0;
    for (embed_word i = 0; i < idlen; i++)
    {
        id = (id << 8) | pdu[off + 2 + i];
    }
    out->invoke_id = id;
    embed_word p = off + 2 + idlen;

    // The next element is the confirmedService (A4 read, A5 write, ...). A PDU with only an invokeID has none.
    if (p < end)
    {
        out->service_tag = pdu[p];
        embed_word sp = p + 1;
        embed_word slen = 0;
        embed_word hdr = 0;
        if (!protocore_ber_len(pdu, end, sp, &slen, &hdr))
        {
            return EMBED_FALSE;
        }
        if (sp + hdr + slen > end)
        {
            return EMBED_FALSE;
        }
        out->service_body = pdu + sp + hdr;
        out->service_len = slen;
    }
    else
    {
        out->service_tag = 0;
        out->service_body = EMBED_NULL;
        out->service_len = 0;
    }
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_MMS
