// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sep2.c
 * @brief IEEE 2030.5 resource codec (see sep2.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_SEP2

#include "services/energy/sep2/sep2.h"
#include "verba_scribo/verba_scribo.h" // verba_*: the text and number writers the builders chain

EMBED_BEGIN_DECLS

static embed_word put_i64(char *out, embed_word cap, embed_word at, embed_i64 v)
{
    if (!EMBED_CALL(verba_finis.ok, VerbaFinisCfg, .cap = cap, .at = at))
    {
        return at;
    }
    return EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = out, .cap = cap, .at = at, .sval = v);
}

static const char *NS = " xmlns=\"urn:ieee:std:2030.5:ns\"";
static const char *DECL = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

embed_word protocore_sep2_device_capability(embed_u32 poll_rate, const char *edev_list_href, const char *derp_list_href,
                                            char *out, embed_word cap)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = DECL);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "<DeviceCapability");
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = NS);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = " pollRate=\"");
    b = put_i64(out, cap, b, poll_rate);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "\">");
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b,
                   .text = "<EndDeviceListLink href=\"");
    b = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = edev_list_href);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "\"/>");
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b,
                   .text = "<DERProgramListLink href=\"");
    b = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = derp_list_href);
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "\"/>");
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b, .text = "</DeviceCapability>");
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = b);
}

embed_word protocore_sep2_end_device(embed_u64 sfdi, const char *lfdi, const char *href, char *out, embed_word cap)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    embed_word b2 = 0;
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = DECL);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "<EndDevice");
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = NS);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = " href=\"");
    b2 = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = href);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "\"><sFDI>");
    b2 = put_i64(out, cap, b2, (embed_i64)sfdi);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "</sFDI><lFDI>");
    b2 = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = lfdi);
    b2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b2, .text = "</lFDI></EndDevice>");
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = b2);
}

embed_word protocore_sep2_der_control(const char *mrid, embed_u32 start, embed_u32 duration, embed_i32 opmod_target_w,
                                      char *out, embed_word cap)
{
    if (!out || cap == 0)
    {
        return 0;
    }
    embed_word b3 = 0;
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3, .text = DECL);
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3, .text = "<DERControl");
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3, .text = NS);
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3, .text = "><mRID>");
    b3 = EMBED_CALL(verba_textus.xml, VerbaTextusCfg, .out = out, .cap = cap, .at = b3, .text = mrid);
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3,
                    .text = "</mRID><interval><start>");
    b3 = put_i64(out, cap, b3, start);
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3, .text = "</start><duration>");
    b3 = put_i64(out, cap, b3, duration);
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3,
                    .text = "</duration></interval><DERControlBase><opModFixedW>");
    b3 = put_i64(out, cap, b3, opmod_target_w);
    b3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = b3,
                    .text = "</opModFixedW></DERControlBase></DERControl>");
    return EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = b3);
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_SEP2
