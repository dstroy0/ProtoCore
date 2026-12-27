// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file senml.c
 * @brief The SenML Pack walk (RFC 8428): once for the JSON representation, once for any binary
 *        codec, plus the Record resolver.
 *
 * Each build walks the Record array and emits one label / value pair per field present. The JSON
 * build writes the labels as member names (sec 5). The binary build hands both spellings to the
 * codec, which writes the sec 6 Table 4 integer map key. The resolve carries the Base Name and Base
 * Time forward and folds them into every Record (sec 4.6).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SENML

#include "services/iot/senml/senml.h"

#include "network_drivers/presentation/codec/json/json.h"
#include "spatium/spatium.h"           // mmgr_span: the region a binary build writes into
#include "verba_scribo/verba_scribo.h" // Sb: the Number rendering, and the resolved-Name concatenation

EMBED_BEGIN_DECLS

// RFC 8428 sec 6 Table 4: the integer map keys the binary representation uses for the labels. Base
// fields take negative labels, the rest non-negative.
#define SENML_LABEL_BASE_NAME (-2)
#define SENML_LABEL_BASE_TIME (-3)
#define SENML_LABEL_NAME 0
#define SENML_LABEL_UNIT 1
#define SENML_LABEL_VALUE 2
#define SENML_LABEL_STRING_VALUE 3
#define SENML_LABEL_BOOLEAN_VALUE 4
#define SENML_LABEL_TIME 6

// The significant digits of a number that is no integer. A double keeps each decimal number of 15 digits.
#define SENML_JSON_NUMBER_DIGITS 15

// Longest rendering of one JSON Number, the NUL included.
#define SENML_JSON_NUMBER_MAX 32

// True when d is an integer inside the int64 range. Thus it converts to one losslessly.
static embed_bool is_integral(double d)
{
    return d >= -9.2e18 && d <= 9.2e18 && d == (double)(embed_i64)d;
}

// Render a Number into a JSON value position: an integer when integral, else a floating-point form
// of SENML_JSON_NUMBER_DIGITS significant digits.
static void json_number(const embed_u8 *work, protocore_json_writer *w, double d)
{
    char tmp[SENML_JSON_NUMBER_MAX]; // the longest number has 15 digits, a sign, a point and an exponent of 5
    embed_word sb = 0;
    if (is_integral(d))
    {
        sb = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb,
                        .sval = (embed_i64)d);
    }
    else
    {
        sb = EMBED_CALL(verba_fractio.g, VerbaFractioCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb, .real = d,
                        .sig = SENML_JSON_NUMBER_DIGITS);
    }
    (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb);
    JsonV.put_raw_args.w = w;
    JsonV.put_raw_args.literal = tmp;
    Json.put_raw(work);
}

// Encode a Number through the codec: an integer when integral, else the shortest floating-point item that keeps it.
static void codec_number(const protocore_codec *c, mmgr_span *w, double d)
{
    if (is_integral(d))
    {
        c->put_int(w, (embed_i64)d);
    }
    else if (d <= PROTOCORE_FLOAT_MAX && d >= -PROTOCORE_FLOAT_MAX &&
             (double)(float)d == d) // the test of the range comes before the cast
    {
        c->put_float(w, (float)d);
    }
    else
    {
        c->put_double(w, d);
    }
}

static embed_bool number_finite(double d)
{
    return (embed_bool)(!EMBED_CALL(verba_fractio.is_nan, VerbaFractioCfg, .real = d) &&
                        !EMBED_CALL(verba_fractio.is_inf, VerbaFractioCfg, .real = d));
}

// True when each Number of the Pack has a finite value. JSON has no form for another one (RFC 8259 sec 6), and the
// binary representation carries the same data model.
static embed_bool numbers_finite(const SenmlRecord *records, embed_word count)
{
    for (embed_word i = 0; i < count; i++)
    {
        const SenmlRecord *r = &records[i];
        if ((r->has_base_time && !number_finite(r->base_time)) || (r->has_time && !number_finite(r->time)) ||
            (r->value_kind == SENML_VALUE_NUMBER && !number_finite(r->value)))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// How many label / value pairs one Record emits, which is the map length the binary build declares.
static embed_word record_fields(const SenmlRecord *r)
{
    embed_word n = 0;
    if (r->base_name)
    {
        n++;
    }
    if (r->has_base_time)
    {
        n++;
    }
    if (r->name)
    {
        n++;
    }
    if (r->unit)
    {
        n++;
    }
    if (r->value_kind != SENML_VALUE_NONE && !(r->value_kind == SENML_VALUE_STRING && !r->string_value))
    {
        n++;
    }
    if (r->has_time)
    {
        n++;
    }
    return n;
}

// Build the JSON representation of ns->pack into ns->json (RFC 8428 sec 5): an array with one
// object per Record, the labels as member names. Reports the length in ns->n.
void protocore_senml_json_build(const embed_u8 *work)
{
    (void)work;
    SenmlV.ok = EMBED_FALSE;
    SenmlV.n = 0;
    const SenmlRecord *records = SenmlV.pack.records;
    const embed_word count = SenmlV.pack.count;
    if (!SenmlV.json.buf || (count && !records) || !numbers_finite(records, count))
    {
        return;
    }
    protocore_json_writer w = {0};
    JsonV.init_args.w = &w;
    JsonV.init_args.buf = SenmlV.json.buf;
    JsonV.init_args.cap = SenmlV.json.cap;
    Json.init(work);
    JsonV.begin_array_args.w = &w;
    Json.begin_array(work);
    for (embed_word i = 0; i < count; i++)
    {
        const SenmlRecord *r = &records[i];
        JsonV.begin_object_args.w = &w;
        Json.begin_object(work);
        if (r->base_name)
        {
            JsonV.kv_str_args.w = &w;
            JsonV.kv_str_args.k = "bn";
            JsonV.kv_str_args.v = r->base_name;
            Json.kv_str(work);
        }
        if (r->has_base_time)
        {
            JsonV.key_args.w = &w;
            JsonV.key_args.k = "bt";
            Json.key(work);
            json_number(work, &w, r->base_time);
        }
        if (r->name)
        {
            JsonV.kv_str_args.w = &w;
            JsonV.kv_str_args.k = "n";
            JsonV.kv_str_args.v = r->name;
            Json.kv_str(work);
        }
        if (r->unit)
        {
            JsonV.kv_str_args.w = &w;
            JsonV.kv_str_args.k = "u";
            JsonV.kv_str_args.v = r->unit;
            Json.kv_str(work);
        }
        switch (r->value_kind)
        {
        case SENML_VALUE_NUMBER:
            JsonV.key_args.w = &w;
            JsonV.key_args.k = "v";
            Json.key(work);
            json_number(work, &w, r->value);
            break;
        case SENML_VALUE_STRING:
            if (r->string_value)
            {
                JsonV.kv_str_args.w = &w;
                JsonV.kv_str_args.k = "vs";
                JsonV.kv_str_args.v = r->string_value;
                Json.kv_str(work);
            }
            break;
        case SENML_VALUE_BOOLEAN:
            JsonV.kv_bool_args.w = &w;
            JsonV.kv_bool_args.k = "vb";
            JsonV.kv_bool_args.v = r->boolean_value;
            Json.kv_bool(work);
            break;
        default: // SENML_VALUE_NONE: the Record has no value
            break;
        }
        if (r->has_time)
        {
            JsonV.key_args.w = &w;
            JsonV.key_args.k = "t";
            Json.key(work);
            json_number(work, &w, r->time);
        }
        JsonV.end_object_args.w = &w;
        Json.end_object(work);
    }
    JsonV.end_array_args.w = &w;
    Json.end_array(work);
    if (!protocore_json_ok(&w))
    {
        return;
    }
    SenmlV.n = protocore_json_length(&w);
    SenmlV.ok = EMBED_TRUE;
}

// Build ns->pack into ns->binary through its codec: an array of Records, each a map whose keys the
// codec writes as the RFC 8428 sec 6 Table 4 integers. Reports the length in ns->n.
void protocore_senml_binary_build(const embed_u8 *work)
{
    (void)work;
    SenmlV.ok = EMBED_FALSE;
    SenmlV.n = 0;
    const protocore_codec *c = SenmlV.binary.codec;
    const SenmlRecord *records = SenmlV.pack.records;
    const embed_word count = SenmlV.pack.count;
    if (!c || !SenmlV.binary.buf || (count && !records) || !numbers_finite(records, count))
    {
        return;
    }
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = SenmlV.binary.buf, .cap = SenmlV.binary.cap);
    c->put_array(&w, count);
    for (embed_word i = 0; i < count; i++)
    {
        const SenmlRecord *r = &records[i];
        c->put_map(&w, record_fields(r));
        if (r->base_name)
        {
            c->put_label(&w, "bn", SENML_LABEL_BASE_NAME);
            c->put_str(&w, r->base_name);
        }
        if (r->has_base_time)
        {
            c->put_label(&w, "bt", SENML_LABEL_BASE_TIME);
            codec_number(c, &w, r->base_time);
        }
        if (r->name)
        {
            c->put_label(&w, "n", SENML_LABEL_NAME);
            c->put_str(&w, r->name);
        }
        if (r->unit)
        {
            c->put_label(&w, "u", SENML_LABEL_UNIT);
            c->put_str(&w, r->unit);
        }
        // record_fields() counts the same kinds. Thus the length of the map is the number of its pairs.
        switch (r->value_kind)
        {
        case SENML_VALUE_NUMBER:
            c->put_label(&w, "v", SENML_LABEL_VALUE);
            codec_number(c, &w, r->value);
            break;
        case SENML_VALUE_STRING:
            if (r->string_value)
            {
                c->put_label(&w, "vs", SENML_LABEL_STRING_VALUE);
                c->put_str(&w, r->string_value);
            }
            break;
        case SENML_VALUE_BOOLEAN:
            c->put_label(&w, "vb", SENML_LABEL_BOOLEAN_VALUE);
            c->put_bool(&w, r->boolean_value);
            break;
        default: // SENML_VALUE_NONE: the Record has no value
            break;
        }
        if (r->has_time)
        {
            c->put_label(&w, "t", SENML_LABEL_TIME);
            codec_number(c, &w, r->time);
        }
    }
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return;
    }
    SenmlV.n = w.pos;
    SenmlV.ok = EMBED_TRUE;
}

// Resolve ns->pack into ns->resolved (RFC 8428 sec 4.6). A Base Name or Base Time becomes active
// for the Record carrying it and every Record after it, until a later one overrides it: each output
// Name is the active Base Name concatenated with the Name, and each output Time is the active Base
// Time added to the Time. Reports the Record count in ns->n.
void protocore_senml_resolve(const embed_u8 *work)
{
    (void)work;
    SenmlV.ok = EMBED_FALSE;
    SenmlV.n = 0;
    const SenmlRecord *in = SenmlV.pack.records;
    SenmlResolved *out = SenmlV.resolved.out;
    if (!in || !out)
    {
        return;
    }
    const char *base_name = EMBED_NULL;
    embed_bool base_time_set = EMBED_FALSE;
    double base_time = 0.0;

    const embed_word count = SenmlV.pack.count < SenmlV.resolved.max ? SenmlV.pack.count : SenmlV.resolved.max;
    for (embed_word i = 0; i < count; i++)
    {
        const SenmlRecord *r = &in[i];
        if (r->base_name)
        {
            base_name = r->base_name;
        }
        if (r->has_base_time)
        {
            base_time = r->base_time;
            base_time_set = EMBED_TRUE;
        }

        SenmlResolved *o = &out[i];
        char *const sb_name_out = o->name;
        embed_word sb_name = 0;
        sb_name = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_name_out, .cap = EMBED_SIZEOF(o->name),
                             .at = sb_name, .text = base_name ? base_name : "");
        sb_name = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = sb_name_out, .cap = EMBED_SIZEOF(o->name),
                             .at = sb_name, .text = r->name ? r->name : "");
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = sb_name_out, .cap = EMBED_SIZEOF(o->name),
                         .at = sb_name);
        if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .out = sb_name_out, .cap = EMBED_SIZEOF(o->name), .at = sb_name))
        {
            // A part of a name is the name of another resource.
            o->name[0] = '\0';
            return;
        }

        o->has_time = base_time_set || r->has_time;
        o->time = (base_time_set ? base_time : 0.0) + (r->has_time ? r->time : 0.0);

        o->unit = r->unit;
        o->value_kind = r->value_kind;
        o->value = r->value;
        o->string_value = r->string_value;
        o->boolean_value = r->boolean_value;
    }
    SenmlV.n = count;
    SenmlV.ok = EMBED_TRUE;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SenmlVars SenmlV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SENML
