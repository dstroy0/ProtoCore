// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file cloudevents.c
 * @brief The CloudEvents 1.0.2 envelope: the Structured Content Mode object and the Binary Content
 *        Mode header read.
 *
 * build_structured drives the JSON writer over the caller's buffer, emitting the REQUIRED attributes
 * in order and then whichever optional ones are present. read_binary looks up one header per
 * context attribute and reports whether the three REQUIRED ones arrived.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_CLOUDEVENTS

#include "services/iot/cloudevents/cloudevents.h"

#include "network_drivers/presentation/codec/json/json.h" // Json: the bounded writer an envelope is built with

EMBED_BEGIN_DECLS

// The JSON member names an envelope carries (JSON Event Format 1.0.2 sec 3), spelled once so the
// has-data and no-data paths emit the same keys.
#define CE_ATTR_SPECVERSION "specversion"
#define CE_ATTR_ID "id"
#define CE_ATTR_SOURCE "source"
#define CE_ATTR_TYPE "type"
#define CE_ATTR_SUBJECT "subject"
#define CE_ATTR_DATACONTENTTYPE "datacontenttype"
#define CE_MEMBER_DATA "data"

// The headers a context attribute maps to in Binary Content Mode: the `ce-` prefixed name
// (HTTP Protocol Binding 1.0.2 sec 3.1.3.1), and `Content-Type` for datacontenttype (sec 3.1.1).
#define CE_HDR_ID "ce-id"
#define CE_HDR_SOURCE "ce-source"
#define CE_HDR_TYPE "ce-type"
#define CE_HDR_SUBJECT "ce-subject"
#define CE_HDR_CONTENT_TYPE "Content-Type"

// The datacontenttype a JSON-format event with none is equivalent to (CloudEvents 1.0.2, section
// "datacontenttype").
#define CE_IMPLIED_DATACONTENTTYPE "application/json"

// An attribute is present when it is a non-empty string: every REQUIRED attribute "MUST be a
// non-empty string", and a present subject "MUST be a non-empty string" (CloudEvents 1.0.2).
static embed_bool ce_present(const char *s)
{
    return s != EMBED_NULL && s[0] != '\0';
}

// Build the one JSON object of Structured Content Mode into ns->envelope, and report its octet
// count in ns->n.
void protocore_cloud_events_build_structured(const embed_u8 *work)
{
    (void)work;
    CloudEventsV.ok = EMBED_FALSE;
    CloudEventsV.n = 0;

    char *out = CloudEventsV.envelope.out;
    const embed_word cap = CloudEventsV.envelope.cap;
    if (!out || cap == 0)
    {
        return;
    }
    // id, source and type are REQUIRED (CloudEvents 1.0.2, section "REQUIRED Attributes").
    if (!ce_present(CloudEventsV.attr.id) || !ce_present(CloudEventsV.attr.source) ||
        !ce_present(CloudEventsV.attr.type))
    {
        return;
    }

    protocore_json_writer w = {0};
    JsonV.init_args.w = &w;
    JsonV.init_args.buf = out;
    JsonV.init_args.cap = cap;
    Json.init(work);
    JsonV.begin_object_args.w = &w;
    Json.begin_object(work);
    JsonV.kv_str_args.w = &w;
    JsonV.kv_str_args.k = CE_ATTR_SPECVERSION;
    JsonV.kv_str_args.v = PROTOCORE_CLOUDEVENTS_SPECVERSION;
    Json.kv_str(work);
    JsonV.kv_str_args.w = &w;
    JsonV.kv_str_args.k = CE_ATTR_ID;
    JsonV.kv_str_args.v = CloudEventsV.attr.id;
    Json.kv_str(work);
    JsonV.kv_str_args.w = &w;
    JsonV.kv_str_args.k = CE_ATTR_SOURCE;
    JsonV.kv_str_args.v = CloudEventsV.attr.source;
    Json.kv_str(work);
    JsonV.kv_str_args.w = &w;
    JsonV.kv_str_args.k = CE_ATTR_TYPE;
    JsonV.kv_str_args.v = CloudEventsV.attr.type;
    Json.kv_str(work);
    if (ce_present(CloudEventsV.attr.subject))
    {
        JsonV.kv_str_args.w = &w;
        JsonV.kv_str_args.k = CE_ATTR_SUBJECT;
        JsonV.kv_str_args.v = CloudEventsV.attr.subject;
        Json.kv_str(work);
    }

    // A JSON value goes out verbatim, a plain string goes out escaped, and either way the member is
    // named `data` (JSON Event Format 1.0.2 sec 3.1.1). A JSON value with no stated datacontenttype
    // takes the implied one.
    if (ce_present(CloudEventsV.data.json))
    {
        const char *dct = CE_IMPLIED_DATACONTENTTYPE;
        if (ce_present(CloudEventsV.attr.datacontenttype))
        {
            dct = CloudEventsV.attr.datacontenttype;
        }
        JsonV.kv_str_args.w = &w;
        JsonV.kv_str_args.k = CE_ATTR_DATACONTENTTYPE;
        JsonV.kv_str_args.v = dct;
        Json.kv_str(work);
        JsonV.key_args.w = &w;
        JsonV.key_args.k = CE_MEMBER_DATA;
        Json.key(work);
        JsonV.put_raw_args.w = &w;
        JsonV.put_raw_args.literal = CloudEventsV.data.json;
        Json.put_raw(work);
    }
    else if (CloudEventsV.data.str)
    {
        if (ce_present(CloudEventsV.attr.datacontenttype))
        {
            JsonV.kv_str_args.w = &w;
            JsonV.kv_str_args.k = CE_ATTR_DATACONTENTTYPE;
            JsonV.kv_str_args.v = CloudEventsV.attr.datacontenttype;
            Json.kv_str(work);
        }
        JsonV.kv_str_args.w = &w;
        JsonV.kv_str_args.k = CE_MEMBER_DATA;
        JsonV.kv_str_args.v = CloudEventsV.data.str;
        Json.kv_str(work);
    }
    else if (ce_present(CloudEventsV.attr.datacontenttype))
    {
        JsonV.kv_str_args.w = &w;
        JsonV.kv_str_args.k = CE_ATTR_DATACONTENTTYPE;
        JsonV.kv_str_args.v = CloudEventsV.attr.datacontenttype;
        Json.kv_str(work);
    }

    JsonV.end_object_args.w = &w;
    Json.end_object(work);
    if (!protocore_json_ok(&w))
    {
        return;
    }
    CloudEventsV.n = protocore_json_length(&w);
    CloudEventsV.ok = EMBED_TRUE;
}

// Take the context attributes off the message's headers, and report whether the three REQUIRED ones
// arrived. The payload is the HTTP body in this mode (HTTP Protocol Binding 1.0.2 sec 3.1.2). Thus the
// data members are cleared and not filled.
void protocore_cloud_events_read_binary(const embed_u8 *work)
{
    (void)work;
    CloudEventsV.ok = EMBED_FALSE;
    CloudEventsV.n = 0;
    CloudEventsV.attr.id = EMBED_NULL;
    CloudEventsV.attr.source = EMBED_NULL;
    CloudEventsV.attr.type = EMBED_NULL;
    CloudEventsV.attr.subject = EMBED_NULL;
    CloudEventsV.attr.datacontenttype = EMBED_NULL;
    CloudEventsV.data.json = EMBED_NULL;
    CloudEventsV.data.str = EMBED_NULL;
    if (!CloudEventsV.msg.req)
    {
        return;
    }

    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), CloudEventsV.msg.req, CE_HDR_ID);
    CloudEventsV.attr.id = http_parser_text;
    const char *http_parser_text2 =
        HttpParser.get_header(protocore_http_parser_span(), CloudEventsV.msg.req, CE_HDR_SOURCE);
    CloudEventsV.attr.source = http_parser_text2;
    const char *http_parser_text3 =
        HttpParser.get_header(protocore_http_parser_span(), CloudEventsV.msg.req, CE_HDR_TYPE);
    CloudEventsV.attr.type = http_parser_text3;
    const char *http_parser_text4 =
        HttpParser.get_header(protocore_http_parser_span(), CloudEventsV.msg.req, CE_HDR_SUBJECT);
    CloudEventsV.attr.subject = http_parser_text4;
    // datacontenttype rides in Content-Type, and a ce-datacontenttype header "MUST NOT also be
    // present in the message" (HTTP Protocol Binding 1.0.2 sec 3.1.1).
    const char *http_parser_text5 =
        HttpParser.get_header(protocore_http_parser_span(), CloudEventsV.msg.req, CE_HDR_CONTENT_TYPE);
    CloudEventsV.attr.datacontenttype = http_parser_text5;

    CloudEventsV.ok =
        ce_present(CloudEventsV.attr.id) && ce_present(CloudEventsV.attr.source) && ce_present(CloudEventsV.attr.type);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
CloudEventsVars CloudEventsV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CLOUDEVENTS
