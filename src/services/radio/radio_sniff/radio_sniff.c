// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file radio_sniff.c
 * @brief Receive-only radio channel sniffer -> pcap capture records (see radio_sniff.h).
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_RADIO_SNIFF

#include "endian/endian.h"
#include "services/radio/radio_sniff/radio_sniff.h"
#include "shared/pcap/pcap.h"

// The entries that this file calls before their definitions. --- the entries
// -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

embed_u32 protocore_radio_sniff_i2f32(const embed_u8 *work, embed_i32 dbm)
{
    (void)work;

    if (dbm == 0)
    {
        return 0;
    }
    embed_u32 sign = 0;
    embed_u32 mag;
    if (dbm < 0)
    {
        sign = 0x80000000u;
        mag = (embed_u32)(-(embed_i64)dbm);
    }
    else
    {
        mag = (embed_u32)dbm;
    }
    int e = 31;
    while (!((mag >> e) & 1u))
    {
        e--; // highest set bit
    }
    embed_u32 exp = (embed_u32)(127 + e);
    embed_u32 mant = (e >= 23) ? ((mag >> (e - 23)) & 0x7FFFFFu) : ((mag << (23 - e)) & 0x7FFFFFu);
    return sign | (exp << 23) | mant;
}

embed_word protocore_radio_sniff_global_header(const embed_u8 *work, embed_u8 *out, embed_word cap)
{
    PcapV.args.out = out;
    PcapV.args.cap = cap;
    PcapV.args.linktype = PROTOCORE_DLT_IEEE802_15_4_TAP;
    Pcap.global_header(work);
    return PcapV.n;
}

embed_word protocore_radio_sniff_tap_record(const embed_u8 *work, embed_u8 *out, embed_word cap, const embed_u8 *frame,
                                            embed_word flen, embed_i32 rssi_dbm, embed_u16 channel, embed_u32 ts_sec,
                                            embed_u32 ts_usec)
{
    if (!out || !frame || flen == 0)
    {
        return 0;
    }
    embed_word caplen = RADIO_SNIFF_TAP_LEN + flen;
    embed_word total = PROTOCORE_PCAP_REC_HDR_LEN + caplen;
    if (cap < total)
    {
        return 0;
    }

    // pcap record header.
    PcapV.args.out = out;
    PcapV.args.cap = cap;
    PcapV.rec.ts_sec = ts_sec;
    PcapV.rec.ts_usec = ts_usec;
    PcapV.rec.caplen = (embed_u32)caplen;
    PcapV.rec.origlen = (embed_u32)caplen;
    Pcap.record_header(work);
    embed_u8 *p = out + PROTOCORE_PCAP_REC_HDR_LEN;

    // 802.15.4 TAP header: version(1)=0, reserved(1)=0, length(2 LE) = whole TAP block.
    p[0] = 0;
    p[1] = 0;
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p + 2, .val = RADIO_SNIFF_TAP_LEN, .width = MMGR_ENDIAN_16);
    // TLV: Received Signal Strength (type 1, len 4), float32 dBm.
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p + 4, .val = 1, .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p + 6, .val = 4, .width = MMGR_ENDIAN_16);
    embed_u32 radio_sniff_u32 = RadioSniff.i2f32(work, rssi_dbm);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p + 8, .val = radio_sniff_u32, .width = MMGR_ENDIAN_32);
    // TLV: Channel Assignment (type 3, len 3 -> padded to 4): channel number(2 LE) + page(1).
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p + 12, .val = 3, .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p + 14, .val = 3, .width = MMGR_ENDIAN_16);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p + 16, .val = channel, .width = MMGR_ENDIAN_16);
    p[18] = 0; // channel page 0
    p[19] = 0; // pad

    // The raw MAC frame.
    embed_u8 *f = p + RADIO_SNIFF_TAP_LEN;
    for (embed_word i = 0; i < flen; i++)
    {
        f[i] = frame[i];
    }
    return total;
}

#endif // PROTOCORE_ENABLE_RADIO_SNIFF
