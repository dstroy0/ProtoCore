// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the Beckhoff ADS / AMS codec (services/fieldbus/ads/ads.h).
//
// The Beckhoff AMS specification gives the layout of the preamble of 38 octets. The AMS/TCP header has a field of zeros
// (2) and the length (4). The AMS header has the AMSNetId and port of the target, and then those of the source. The
// command id, the state flags, cbData, the error and the invoke id follow. Each field is little-endian.
//
// The case test_ams_header_octet_layout has the whole frame as octets of that layout. An encoder that swaps the target
// and the source cannot pass it. A big-endian port or a length that counts the AMS/TCP header cannot pass it either.
//
// The other cases use the published constants. The TCP port is 48898, and the command ids are 1 to 9. The state flags
// are 0x0004 for a request and 0x0005 for a response. The index groups of the symbols are 0xF003 and 0xF005.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/fieldbus/ads/ads.h"

#include <unity.h>

static embed_u8 ads_work[16]; // the borrow an entry takes; Ads never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// One route: AMSNetId 5.18.3.4.1.1 port 851 (the first TwinCAT 3 PLC runtime) answers a client at
// 192.168.1.10.1.1 port 33000.
static AdsRequest route(void)
{
    AdsRequest r;
    static const embed_u8 TARGET[ADS_NET_ID_LEN] = {5, 18, 3, 4, 1, 1};
    static const embed_u8 SOURCE[ADS_NET_ID_LEN] = {192, 168, 1, 10, 1, 1};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (r.target.net_id), .src = (TARGET), .bytes = (ADS_NET_ID_LEN));
    r.target.port = 851;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (r.source.net_id), .src = (SOURCE), .bytes = (ADS_NET_ID_LEN));
    r.source.port = 33000;
    r.invoke_id = 0x12345678u;
    return r;
}

// The AMS/TCP port is 0xBF02 = 48898, and the sum of the header widths is 38, the length of the preamble.
void test_published_constants(void)
{
    TEST_ASSERT_EQUAL_UINT16(48898u, ADS_TCP_PORT);
    TEST_ASSERT_EQUAL_HEX16(0xBF02u, ADS_TCP_PORT);
    TEST_ASSERT_EQUAL_INT(6, ADS_AMSTCP_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(32, ADS_AMS_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(38, ADS_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(ADS_AMSTCP_HDR_LEN + ADS_AMS_HDR_LEN, ADS_HDR_LEN);

    // Command ids are the AMS numbering, 1..9 with no gaps.
    TEST_ASSERT_EQUAL_INT(1, ADS_COMMAND_READ_DEVICE_INFO);
    TEST_ASSERT_EQUAL_INT(2, ADS_COMMAND_READ);
    TEST_ASSERT_EQUAL_INT(3, ADS_COMMAND_WRITE);
    TEST_ASSERT_EQUAL_INT(4, ADS_COMMAND_READ_STATE);
    TEST_ASSERT_EQUAL_INT(5, ADS_COMMAND_WRITE_CONTROL);
    TEST_ASSERT_EQUAL_INT(6, ADS_COMMAND_ADD_NOTIFICATION);
    TEST_ASSERT_EQUAL_INT(7, ADS_COMMAND_DEL_NOTIFICATION);
    TEST_ASSERT_EQUAL_INT(8, ADS_COMMAND_NOTIFICATION);
    TEST_ASSERT_EQUAL_INT(9, ADS_COMMAND_READ_WRITE);

    // A request carries the ADS-command bit alone; a reply ORs in the response bit.
    TEST_ASSERT_EQUAL_HEX16(0x0004u, ADS_STATE_REQUEST);
    TEST_ASSERT_EQUAL_HEX16(0x0005u, ADS_STATE_REPLY);
    TEST_ASSERT_EQUAL_HEX16(ADS_STATE_REQUEST | ADS_STATE_RESPONSE, ADS_STATE_REPLY);
}

// ReadDeviceInfo has no payload. Thus its frame is the preamble alone, and the AMS layout gives each octet of it:
//
// ```
//   00 00                       AMS/TCP reserved
//   20 00 00 00                 length = 32 (AMS header) + 0 (cbData), little-endian
//   05 12 03 04 01 01           target AMSNetId 5.18.3.4.1.1, in order
//   53 03                       target port 851 = 0x0353, little-endian
//   C0 A8 01 0A 01 01           source AMSNetId 192.168.1.10.1.1
//   E8 80                       source port 33000 = 0x80E8, little-endian
//   01 00                       cmd 1 = ReadDeviceInfo
//   04 00                       state flags = ADS_STATE_ADS_COMMAND, response bit clear
//   00 00 00 00                 cbData
//   00 00 00 00                 error code, zero on a request
//   78 56 34 12                 invoke id 0x12345678, little-endian
// ```
void test_ams_header_octet_layout(void)
{
    static const embed_u8 WANT[ADS_HDR_LEN] = {
        0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x05, 0x12, 0x03, 0x04, 0x01, 0x01, 0x53,
        0x03, 0xC0, 0xA8, 0x01, 0x0A, 0x01, 0x01, 0xE8, 0x80, 0x01, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x78, 0x56, 0x34, 0x12,
    };
    AdsRequest r = route();
    embed_u8 buf[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (buf), .val = (embed_u8)(0xEE), .bytes = (EMBED_SIZEOF(buf)));
    AdsV.build_read_device_info_args.buf = buf;
    AdsV.build_read_device_info_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_device_info_args.r = &r;
    Ads.build_read_device_info(ads_work);
    embed_word n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, buf, ADS_HDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, buf[ADS_HDR_LEN]); // nothing written past the frame
}

// The AMS/TCP length field counts the AMS header plus cbData and excludes its own 6 octets. Thus for
// a Read (payload = IndexGroup + IndexOffset + Length = 12) it reads 32 + 12 = 44 = 0x2C.
void test_read_request_length_and_payload(void)
{
    AdsRequest r = route();
    embed_u8 buf[64];
    AdsV.build_read_args.buf = buf;
    AdsV.build_read_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_args.r = &r;
    AdsV.build_read_args.index_group = ADS_IGRP_SYM_VAL_BY_HANDLE;
    AdsV.build_read_args.index_offset = 0x00010001u;
    AdsV.build_read_args.read_len = 4;
    Ads.build_read(ads_work);
    embed_word n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN + 12u, n);

    static const embed_u8 LEN_LE[4] = {0x2C, 0x00, 0x00, 0x00}; // 44
    TEST_ASSERT_EQUAL_HEX8_ARRAY(LEN_LE, buf + 2, 4);
    TEST_ASSERT_EQUAL_HEX8(0x02u, buf[22]); // cmd 2 = Read
    TEST_ASSERT_EQUAL_HEX8(0x00u, buf[23]);
    static const embed_u8 CBDATA_LE[4] = {0x0C, 0x00, 0x00, 0x00}; // 12
    TEST_ASSERT_EQUAL_HEX8_ARRAY(CBDATA_LE, buf + 26, 4);

    // payload: IndexGroup 0xF005, IndexOffset 0x00010001, Length 4, each 32-bit little-endian
    static const embed_u8 PAYLOAD[12] = {0x05, 0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, buf + ADS_HDR_LEN, 12);
}

// The parser reads back what the builder laid down, target and source not swapped.
void test_header_round_trip(void)
{
    AdsRequest r = route();
    embed_u8 buf[64];
    AdsV.build_read_state_args.buf = buf;
    AdsV.build_read_state_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_state_args.r = &r;
    Ads.build_read_state(ads_work);
    embed_word n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN, n);

    AdsAmsHeader h;
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r.target.net_id, h.target.net_id, ADS_NET_ID_LEN);
    TEST_ASSERT_EQUAL_UINT16(851u, h.target.port);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r.source.net_id, h.source.net_id, ADS_NET_ID_LEN);
    TEST_ASSERT_EQUAL_UINT16(33000u, h.source.port);
    TEST_ASSERT_EQUAL_INT(ADS_COMMAND_READ_STATE, h.cmd);
    TEST_ASSERT_EQUAL_HEX16(ADS_STATE_REQUEST, h.state_flags);
    TEST_ASSERT_EQUAL_UINT32(0u, h.data_len);
    TEST_ASSERT_EQUAL_UINT32(0u, h.error_code);
    TEST_ASSERT_EQUAL_HEX32(0x12345678u, h.invoke_id);
    TEST_ASSERT_EQUAL_PTR(buf + ADS_HDR_LEN, h.data);
}

// A Write frame carries IndexGroup + IndexOffset + Length + Data, and cbData counts the data too.
void test_write_frames_the_data_after_the_length(void)
{
    AdsRequest r = route();
    static const embed_u8 DATA[3] = {0xDE, 0xAD, 0xBE};
    embed_u8 buf[64];
    AdsV.build_write_args.buf = buf;
    AdsV.build_write_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_write_args.r = &r;
    AdsV.build_write_args.index_group = ADS_IGRP_PLC_RW_M;
    AdsV.build_write_args.index_offset = 0x20u;
    AdsV.build_write_args.data = DATA;
    AdsV.build_write_args.len = EMBED_SIZEOF(DATA);
    Ads.build_write(ads_work);
    embed_word n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN + 12u + 3u, n);

    AdsAmsHeader h;
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_INT(ADS_COMMAND_WRITE, h.cmd);
    TEST_ASSERT_EQUAL_UINT32(15u, h.data_len); // 12 + 3

    // index group 0x4020 (%M flag memory), offset 0x20, length 3, then the data
    static const embed_u8 PAYLOAD[15] = {0x20, 0x40, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
                                         0x03, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, h.data, 15);

    AdsV.build_write_args.buf = buf;
    AdsV.build_write_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_write_args.r = &r;
    AdsV.build_write_args.index_group = 0;
    AdsV.build_write_args.index_offset = 0;
    AdsV.build_write_args.data = EMBED_NULL;
    AdsV.build_write_args.len = 4;
    Ads.build_write(ads_work);
    TEST_ASSERT_EQUAL_size_t(0u, AdsV.n); // len without data
}

// ReadWrite is the symbol-by-name workhorse: write the symbol name to index group 0xF003 and read
// back the 4-octet handle. Its payload is IG + IO + ReadLen + WriteLen + WriteData = 16 + n.
void test_read_write_symbol_by_name(void)
{
    AdsRequest r = route();
    static const embed_u8 NAME[8] = {'M', 'A', 'I', 'N', '.', 'v', 'a', 'l'};
    embed_u8 buf[80];
    AdsV.build_read_write_args.buf = buf;
    AdsV.build_read_write_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_write_args.r = &r;
    AdsV.build_read_write_args.index_group = ADS_IGRP_SYM_HND_BY_NAME;
    AdsV.build_read_write_args.index_offset = 0;
    AdsV.build_read_write_args.read_len = 4;
    AdsV.build_read_write_args.write_data = NAME;
    AdsV.build_read_write_args.write_len = EMBED_SIZEOF(NAME);
    Ads.build_read_write(ads_work);
    embed_word n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN + 16u + 8u, n);

    AdsAmsHeader h;
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_INT(ADS_COMMAND_READ_WRITE, h.cmd);
    TEST_ASSERT_EQUAL_UINT32(24u, h.data_len);

    static const embed_u8 PAYLOAD[24] = {0x03, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
                                         0x08, 0x00, 0x00, 0x00, 'M',  'A',  'I',  'N',  '.',  'v',  'a',  'l'};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, h.data, 24);
}

// WriteControl names the requested ADSSTATE and device state ahead of its data block.
void test_write_control_carries_the_state_pair(void)
{
    AdsRequest r = route();
    embed_u8 buf[64];
    AdsV.build_write_control_args.buf = buf;
    AdsV.build_write_control_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_write_control_args.r = &r;
    AdsV.build_write_control_args.protocore_ads_state = ADS_STATE_RUN;
    AdsV.build_write_control_args.device_state = 0;
    AdsV.build_write_control_args.data = EMBED_NULL;
    AdsV.build_write_control_args.len = 0;
    Ads.build_write_control(ads_work);
    embed_word n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN + 8u, n);

    AdsAmsHeader h;
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_INT(ADS_COMMAND_WRITE_CONTROL, h.cmd);
    // AdsState 5 = Run, DeviceState 0, Length 0, all little-endian
    static const embed_u8 PAYLOAD[8] = {0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, h.data, 8);
    TEST_ASSERT_EQUAL_INT(5, ADS_STATE_RUN);
}

// AddDeviceNotification's payload is 40 octets: six 32-bit fields plus 16 reserved zero octets.
void test_add_notification_payload_is_forty_octets(void)
{
    AdsRequest r = route();
    embed_u8 buf[96];
    AdsV.build_add_notification_args.buf = buf;
    AdsV.build_add_notification_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_add_notification_args.r = &r;
    AdsV.build_add_notification_args.index_group = ADS_IGRP_SYM_VAL_BY_HANDLE;
    AdsV.build_add_notification_args.index_offset = 0x11u;
    AdsV.build_add_notification_args.length = 2;
    AdsV.build_add_notification_args.mode = ADS_TRANS_MODE_SERVER_ON_CHANGE;
    AdsV.build_add_notification_args.max_delay = 0;
    AdsV.build_add_notification_args.cycle_time = 1000000;
    Ads.build_add_notification(ads_work);
    embed_word n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN + 40u, n);

    AdsAmsHeader h;
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_INT(ADS_COMMAND_ADD_NOTIFICATION, h.cmd);
    TEST_ASSERT_EQUAL_UINT32(40u, h.data_len);

    // 0xF005, offset 0x11, length 2, mode 4 (server on change), max delay 0,
    // cycle time 1000000 = 0x000F4240 -> 40 42 0F 00, then 16 reserved zeros.
    static const embed_u8 PAYLOAD[40] = {
        0x05, 0xF0, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    TEST_ASSERT_EQUAL_HEX8_ARRAY(PAYLOAD, h.data, 40);
    TEST_ASSERT_EQUAL_INT(4, ADS_TRANS_MODE_SERVER_ON_CHANGE);

    AdsV.build_del_notification_args.buf = buf;
    AdsV.build_del_notification_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_del_notification_args.r = &r;
    AdsV.build_del_notification_args.notification_handle = 0x0000002Au;
    Ads.build_del_notification(ads_work);
    n = AdsV.n;
    TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN + 4u, n);
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_INT(ADS_COMMAND_DEL_NOTIFICATION, h.cmd);
    static const embed_u8 HANDLE[4] = {0x2A, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(HANDLE, h.data, 4);
}

// Read / ReadWrite response: Result(4) + Length(4) + Data(Length), all little-endian.
void test_parse_read_response(void)
{
    static const embed_u8 RESP[12] = {0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04};
    AdsReadResult res;
    AdsV.parse_read_args.data = RESP;
    AdsV.parse_read_args.data_len = EMBED_SIZEOF(RESP);
    AdsV.parse_read_args.out = &res;
    Ads.parse_read(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, res.result);
    TEST_ASSERT_EQUAL_UINT32(4u, res.len);
    TEST_ASSERT_EQUAL_PTR(RESP + 8, res.data);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(RESP + 8, res.data, 4);

    // An error result: ADS error 0x00000706 (invalid index group / symbol not found).
    static const embed_u8 ERR[8] = {0x06, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    AdsV.parse_read_args.data = ERR;
    AdsV.parse_read_args.data_len = EMBED_SIZEOF(ERR);
    AdsV.parse_read_args.out = &res;
    Ads.parse_read(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x00000706u, res.result);
    TEST_ASSERT_EQUAL_UINT32(0u, res.len);

    // The parse refuses a Length that runs past the buffer.
    static const embed_u8 LIES[10] = {0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0xAA, 0xBB};
    AdsV.parse_read_args.data = LIES;
    AdsV.parse_read_args.data_len = EMBED_SIZEOF(LIES);
    AdsV.parse_read_args.out = &res;
    Ads.parse_read(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
    AdsV.parse_read_args.data = RESP;
    AdsV.parse_read_args.data_len = 7;
    AdsV.parse_read_args.out = &res;
    Ads.parse_read(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok); // shorter than Result + Length
}

// ReadState response: Result(4) + AdsState(2) + DeviceState(2).
void test_parse_read_state_response(void)
{
    static const embed_u8 RESP[8] = {0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x00};
    AdsReadStateResult st;
    AdsV.parse_read_state_args.data = RESP;
    AdsV.parse_read_state_args.data_len = EMBED_SIZEOF(RESP);
    AdsV.parse_read_state_args.out = &st;
    Ads.parse_read_state(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, st.result);
    TEST_ASSERT_EQUAL_UINT16(ADS_STATE_RUN, st.protocore_ads_state);
    TEST_ASSERT_EQUAL_UINT16(1u, st.device_state);
    AdsV.parse_read_state_args.data = RESP;
    AdsV.parse_read_state_args.data_len = 7;
    AdsV.parse_read_state_args.out = &st;
    Ads.parse_read_state(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);

    embed_u32 result = 0xFFFFFFFFu;
    AdsV.parse_result_args.data = RESP;
    AdsV.parse_result_args.data_len = EMBED_SIZEOF(RESP);
    AdsV.parse_result_args.result = &result;
    Ads.parse_result(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, result);
    AdsV.parse_result_args.data = RESP;
    AdsV.parse_result_args.data_len = 3;
    AdsV.parse_result_args.result = &result;
    Ads.parse_result(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
}

// ReadDeviceInfo response: Result(4) + Major(1) + Minor(1) + Build(2) + Name(16). The name field always has
// 16 octets, and it can have no NUL. Thus the parser puts a NUL behind its own copy.
void test_parse_device_info_terminates_a_full_name(void)
{
    static const embed_u8 RESP[24] = {
        0x00, 0x00, 0x00, 0x00,                     // result
        0x03, 0x01, 0x0F, 0x10,                     // 3.1 build 0x100F = 4111
        'T',  'w',  'i',  'n',  'C', 'A', 'T', '3', // name, all 16 octets used
        'P',  'l',  'c',  'R',  'u', 'n', 't', 'm',
    };
    AdsDeviceInfo info;
    AdsV.parse_read_device_info_args.data = RESP;
    AdsV.parse_read_device_info_args.data_len = EMBED_SIZEOF(RESP);
    AdsV.parse_read_device_info_args.out = &info;
    Ads.parse_read_device_info(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, info.result);
    TEST_ASSERT_EQUAL_UINT8(3u, info.version_major);
    TEST_ASSERT_EQUAL_UINT8(1u, info.version_minor);
    TEST_ASSERT_EQUAL_UINT16(4111u, info.version_build);
    TEST_ASSERT_EQUAL_STRING("TwinCAT3PlcRuntm", info.device_name);
    TEST_ASSERT_EQUAL_size_t(
        16u, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (info.device_name), .cap = MMGR_CARCER_MAX));

    AdsV.parse_read_device_info_args.data = RESP;
    AdsV.parse_read_device_info_args.data_len = 23;
    AdsV.parse_read_device_info_args.out = &info;
    Ads.parse_read_device_info(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
}

// AddDeviceNotification response: Result(4) + NotificationHandle(4).
void test_parse_add_notification_response(void)
{
    static const embed_u8 RESP[8] = {0x00, 0x00, 0x00, 0x00, 0x21, 0x43, 0x65, 0x87};
    embed_u32 result = 1, handle = 0;
    AdsV.parse_add_notification_args.data = RESP;
    AdsV.parse_add_notification_args.data_len = EMBED_SIZEOF(RESP);
    AdsV.parse_add_notification_args.result = &result;
    AdsV.parse_add_notification_args.handle = &handle;
    Ads.parse_add_notification(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, result);
    TEST_ASSERT_EQUAL_HEX32(0x87654321u, handle);
    AdsV.parse_add_notification_args.data = RESP;
    AdsV.parse_add_notification_args.data_len = 7;
    AdsV.parse_add_notification_args.result = &result;
    AdsV.parse_add_notification_args.handle = &handle;
    Ads.parse_add_notification(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
}

// One DeviceNotification stamp with two samples. The walk gives both to the callback.
//
// The timestamp is a Windows FILETIME, 100 ns ticks since 1601-01-01 UTC. The value used here is
// the FILETIME of the Unix epoch, derived from the calendar alone:
//
// ```
//   1601-01-01 .. 1970-01-01 = 369 years = 369*365 = 134685 days,
//   plus leap days for 1604..1968 every 4th year = 92, less 1700/1800/1900 = 3. Thus +89
//                            = 134774 days
//   134774 * 86400 = 11644473600 s, * 10^7 ticks/s = 116444736000000000 = 0x019DB1DED53E8000
// ```
static embed_u32 g_calls;
static embed_u32 g_handles[4];
static embed_u64 g_stamp;
static embed_u8 g_first_sample;

static void on_sample(embed_u32 handle, const embed_u8 *sample, embed_u32 sample_len, embed_u64 timestamp, void *user)
{
    (void)user;
    if (g_calls < 4)
    {
        g_handles[g_calls] = handle;
    }
    if (g_calls == 0 && sample_len > 0)
    {
        g_first_sample = sample[0];
    }
    g_stamp = timestamp;
    g_calls++;
}

void test_walks_a_notification_stamp(void)
{
    static const embed_u8 NOTE[] = {
        0x24, 0x00, 0x00, 0x00,                                     // Length = 36 octets after this field
        0x01, 0x00, 0x00, 0x00,                                     // Stamps = 1
        0x00, 0x80, 0x3E, 0xD5, 0xDE, 0xB1, 0x9D, 0x01,             // FILETIME 0x019DB1DED53E8000, little-endian
        0x02, 0x00, 0x00, 0x00,                                     // Samples = 2
        0x0A, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x11, 0x22, // handle 10, size 2
        0x0B, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x33, 0x44, // handle 11, size 2
    };
    g_calls = 0;
    g_stamp = 0;
    g_first_sample = 0;
    AdsV.parse_notification_args.data = NOTE;
    AdsV.parse_notification_args.data_len = EMBED_SIZEOF(NOTE);
    AdsV.parse_notification_args.on_sample = on_sample;
    AdsV.parse_notification_args.user = EMBED_NULL;
    Ads.parse_notification(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(2u, g_calls);
    TEST_ASSERT_EQUAL_UINT32(10u, g_handles[0]);
    TEST_ASSERT_EQUAL_UINT32(11u, g_handles[1]);
    TEST_ASSERT_EQUAL_HEX8(0x11u, g_first_sample);
    TEST_ASSERT_EQUAL_HEX64(0x019DB1DED53E8000ull, g_stamp);

    // A sample size that runs off the end aborts the walk instead of reading past the buffer.
    static const embed_u8 TRUNC[] = {
        0x19, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // Length = 25, the octets that follow
        0x00, 0x80, 0x3E, 0xD5, 0xDE, 0xB1, 0x9D, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x0A, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x11, // size 64, only 1 octet present
    };
    g_calls = 0;
    AdsV.parse_notification_args.data = TRUNC;
    AdsV.parse_notification_args.data_len = EMBED_SIZEOF(TRUNC);
    AdsV.parse_notification_args.on_sample = on_sample;
    AdsV.parse_notification_args.user = EMBED_NULL;
    Ads.parse_notification(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, g_calls);
    AdsV.parse_notification_args.data = NOTE;
    AdsV.parse_notification_args.data_len = 7;
    AdsV.parse_notification_args.on_sample = on_sample;
    AdsV.parse_notification_args.user = EMBED_NULL;
    Ads.parse_notification(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
}

// The parse refuses a frame with an AMS/TCP reserved field that is not 0, and a length below the AMS header. It also
// refuses a length or a cbData past the octets that arrived.
void test_malformed_framing_is_refused(void)
{
    AdsRequest r = route();
    embed_u8 buf[64];
    AdsV.build_read_state_args.buf = buf;
    AdsV.build_read_state_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_state_args.r = &r;
    Ads.build_read_state(ads_work);
    embed_word n = AdsV.n;
    AdsAmsHeader h;

    embed_u8 bad[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (n));
    bad[0] = 0x01; // reserved must be zero
    AdsV.parse_ams_header_args.buf = bad;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (n));
    bad[2] = 0x1F; // length 31 < the 32-octet AMS header
    AdsV.parse_ams_header_args.buf = bad;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (n));
    bad[2] = 0xFF; // length promises far more than arrived
    bad[3] = 0x00;
    AdsV.parse_ams_header_args.buf = bad;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (bad), .src = (buf), .bytes = (n));
    bad[26] = 0x40; // cbData 64 with a frame that carries none
    AdsV.parse_ams_header_args.buf = bad;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);

    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = (embed_word)ADS_HDR_LEN - 1;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
    AdsV.parse_ams_header_args.buf = EMBED_NULL;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = EMBED_NULL;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
}

// A buffer that cannot hold the whole frame yields 0 and not a truncated one.
void test_builders_refuse_a_short_buffer(void)
{
    AdsRequest r = route();
    embed_u8 buf[64];
    AdsV.build_read_device_info_args.buf = buf;
    AdsV.build_read_device_info_args.cap = (embed_word)ADS_HDR_LEN - 1;
    AdsV.build_read_device_info_args.r = &r;
    Ads.build_read_device_info(ads_work);
    TEST_ASSERT_EQUAL_size_t(0u, AdsV.n);
    AdsV.build_read_args.buf = buf;
    AdsV.build_read_args.cap = (embed_word)ADS_HDR_LEN + 11u;
    AdsV.build_read_args.r = &r;
    AdsV.build_read_args.index_group = 0;
    AdsV.build_read_args.index_offset = 0;
    AdsV.build_read_args.read_len = 4;
    Ads.build_read(ads_work);
    TEST_ASSERT_EQUAL_size_t(0u, AdsV.n);
    AdsV.build_read_device_info_args.buf = EMBED_NULL;
    AdsV.build_read_device_info_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_device_info_args.r = &r;
    Ads.build_read_device_info(ads_work);
    TEST_ASSERT_EQUAL_size_t(0u, AdsV.n);
    AdsV.build_read_device_info_args.buf = buf;
    AdsV.build_read_device_info_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_device_info_args.r = EMBED_NULL;
    Ads.build_read_device_info(ads_work);
    TEST_ASSERT_EQUAL_size_t(0u, AdsV.n);
}

// Each length of ADS has 32 bits. A sum with the length wraps in 32 bits, and the reader must refuse it on each target.
void test_a_length_near_two_to_the_32_is_refused(void)
{
    AdsRequest r = route();
    embed_u8 buf[64];
    AdsV.build_read_state_args.buf = buf;
    AdsV.build_read_state_args.cap = EMBED_SIZEOF(buf);
    AdsV.build_read_state_args.r = &r;
    Ads.build_read_state(ads_work);
    const embed_word n = AdsV.n;
    AdsAmsHeader h;
    AdsV.parse_ams_header_args.buf = buf;
    AdsV.parse_ams_header_args.len = n;
    AdsV.parse_ams_header_args.out = &h;
    // The length of the AMS/TCP header, and then cbData of the AMS header
    static const embed_word FIELD[2] = {2u, 26u};
    for (embed_word k = 0u; k < 2u; k++)
    {
        embed_u8 kept[4];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = kept, .src = buf + FIELD[k], .bytes = EMBED_SIZEOF(kept));
        EMBED_CALL(memor.set, MemoriaCfg, .dst = buf + FIELD[k], .val = 0xFF, .bytes = EMBED_SIZEOF(kept));
        Ads.parse_ams_header(ads_work);
        TEST_ASSERT_FALSE(AdsV.ok);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + FIELD[k], .src = kept, .bytes = EMBED_SIZEOF(kept));
        Ads.parse_ams_header(ads_work);
        TEST_ASSERT_TRUE(AdsV.ok);
    }

    static const embed_u8 RESP[10] = {0x00, 0x00, 0x00, 0x00, 0xFC, 0xFF, 0xFF, 0xFF, 0xAA, 0xBB};
    AdsReadResult res;
    AdsV.parse_read_args.data = RESP;
    AdsV.parse_read_args.data_len = EMBED_SIZEOF(RESP);
    AdsV.parse_read_args.out = &res;
    Ads.parse_read(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);

    static const embed_u8 LENGTH[8] = {0xFE, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00};
    static const embed_u8 SAMPLE[29] = {
        0x19, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // Length = 25, the octets that follow, and one stamp
        0x00, 0x80, 0x3E, 0xD5, 0xDE, 0xB1, 0x9D, 0x01, 0x01, 0x00, 0x00, 0x00, // one sample
        0x0A, 0x00, 0x00, 0x00, 0xF0, 0xFF, 0xFF, 0xFF, 0x11,                   // size 0xFFFFFFF0, one octet present
    };
    g_calls = 0;
    AdsV.parse_notification_args.on_sample = on_sample;
    AdsV.parse_notification_args.user = EMBED_NULL;
    AdsV.parse_notification_args.data = LENGTH;
    AdsV.parse_notification_args.data_len = EMBED_SIZEOF(LENGTH);
    Ads.parse_notification(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
    AdsV.parse_notification_args.data = SAMPLE;
    AdsV.parse_notification_args.data_len = EMBED_SIZEOF(SAMPLE);
    Ads.parse_notification(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
    TEST_ASSERT_EQUAL_UINT32(0u, g_calls);
}

// Builds each request that carries data, with one buffer and one data length. Gives the octets that each one made.
static void build_each_with_data(embed_u8 *buf, embed_word cap, const embed_u8 *data, embed_u32 len, embed_word made[3])
{
    static AdsRequest r;
    r = route();
    AdsV.build_write_args = (AdsBuildWriteArgs){.buf = buf, .cap = cap, .r = &r, .data = data, .len = len};
    Ads.build_write(ads_work);
    made[0] = AdsV.n;
    AdsV.build_read_write_args =
        (AdsBuildReadWriteArgs){.buf = buf, .cap = cap, .r = &r, .write_data = data, .write_len = len};
    Ads.build_read_write(ads_work);
    made[1] = AdsV.n;
    AdsV.build_write_control_args =
        (AdsBuildWriteControlArgs){.buf = buf, .cap = cap, .r = &r, .data = data, .len = len};
    Ads.build_write_control(ads_work);
    made[2] = AdsV.n;
}

// A request with no data is its fixed fields. A length with no data gives no request, and a buffer one octet short
// gives none. A length near two to the 32 also gives none. No octet goes past the buffer.
void test_requests_with_data_keep_their_bounds(void)
{
    static const embed_word FIXED[3] = {12u, 16u, 8u};
    static const embed_u8 DATA[2] = {0xAAu, 0xBBu};
    embed_u8 buf[64];
    embed_word made[3];
    build_each_with_data(buf, EMBED_SIZEOF(buf), EMBED_NULL, 0u, made);
    for (embed_word k = 0u; k < 3u; k++)
    {
        TEST_ASSERT_EQUAL_size_t((embed_word)ADS_HDR_LEN + FIXED[k], made[k]);
    }
    build_each_with_data(buf, EMBED_SIZEOF(buf), EMBED_NULL, 1u, made);
    for (embed_word k = 0u; k < 3u; k++)
    {
        TEST_ASSERT_EQUAL_size_t(0u, made[k]);
    }
    for (embed_word k = 0u; k < 3u; k++)
    {
        const embed_word need = (embed_word)ADS_HDR_LEN + FIXED[k] + EMBED_SIZEOF(DATA);
        build_each_with_data(buf, need, DATA, EMBED_SIZEOF(DATA), made);
        TEST_ASSERT_EQUAL_size_t(need, made[k]);
        build_each_with_data(buf, need - 1u, DATA, EMBED_SIZEOF(DATA), made);
        TEST_ASSERT_EQUAL_size_t(0u, made[k]);
    }
    // Each sum of a fixed length with one of these lengths wraps to a small number.
    for (embed_u32 len = 0xFFFFFFF0u; len != 0u; len++)
    {
        build_each_with_data(buf, EMBED_SIZEOF(buf), DATA, len, made);
        for (embed_word k = 0u; k < 3u; k++)
        {
            TEST_ASSERT_EQUAL_size_t(0u, made[k]);
        }
    }
}

// The two notification requests need their whole length too.
void test_notification_requests_keep_their_bounds(void)
{
    static AdsRequest r;
    r = route();
    embed_u8 buf[80];
    AdsV.build_add_notification_args =
        (AdsBuildAddNotificationArgs){.buf = buf, .cap = (embed_word)ADS_HDR_LEN + 39u, .r = &r, .length = 4u};
    Ads.build_add_notification(ads_work);
    TEST_ASSERT_EQUAL_size_t(0u, AdsV.n);
    AdsV.build_del_notification_args =
        (AdsBuildDelNotificationArgs){.buf = buf, .cap = (embed_word)ADS_HDR_LEN + 3u, .r = &r};
    Ads.build_del_notification(ads_work);
    TEST_ASSERT_EQUAL_size_t(0u, AdsV.n);
}

// The preamble starts with two octets of zero.
void test_a_preamble_with_a_reserved_octet_set_is_refused(void)
{
    AdsRequest r = route();
    AdsAmsHeader h;
    embed_u8 buf[64];
    AdsV.build_read_state_args = (AdsBuildReadStateArgs){.buf = buf, .cap = EMBED_SIZEOF(buf), .r = &r};
    Ads.build_read_state(ads_work);
    AdsV.parse_ams_header_args = (AdsParseAmsHeaderArgs){.buf = buf, .len = AdsV.n, .out = &h};
    for (embed_word k = 0u; k < 2u; k++)
    {
        buf[k] = 1u;
        Ads.parse_ams_header(ads_work);
        TEST_ASSERT_FALSE(AdsV.ok);
        buf[k] = 0u;
    }
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_TRUE(AdsV.ok);
    AdsV.parse_ams_header_args.buf = EMBED_NULL;
    Ads.parse_ams_header(ads_work);
    TEST_ASSERT_FALSE(AdsV.ok);
}

// Each reader of a response refuses an absent operand and a payload one octet short.
void test_the_readers_refuse_an_absent_operand(void)
{
    static const embed_u8 DATA[ADS_DEVICE_NAME_LEN + 8] = {0};
    AdsReadResult read;
    AdsReadStateResult state;
    AdsDeviceInfo info;
    embed_u32 result = 0u;
    embed_u32 handle = 0u;
    // One round is the whole call, and each of the others takes one operand away.
    for (int absent = 0; absent < 5; absent++)
    {
        const embed_u8 *data = absent == 1 ? EMBED_NULL : DATA;
        const embed_word less = absent == 3 ? 1u : 0u;
        const embed_bool whole = absent == 0 || absent == 4;
        AdsV.parse_read_args =
            (AdsParseReadArgs){.data = data, .data_len = 8u - less, .out = absent == 2 ? EMBED_NULL : &read};
        Ads.parse_read(ads_work);
        TEST_ASSERT_EQUAL(whole, AdsV.ok);
        AdsV.parse_result_args =
            (AdsParseResultArgs){.data = data, .data_len = 4u - less, .result = absent == 2 ? EMBED_NULL : &result};
        Ads.parse_result(ads_work);
        TEST_ASSERT_EQUAL(whole, AdsV.ok);
        AdsV.parse_read_state_args =
            (AdsParseReadStateArgs){.data = data, .data_len = 8u - less, .out = absent == 2 ? EMBED_NULL : &state};
        Ads.parse_read_state(ads_work);
        TEST_ASSERT_EQUAL(whole, AdsV.ok);
        AdsV.parse_read_device_info_args = (AdsParseReadDeviceInfoArgs){
            .data = data, .data_len = EMBED_SIZEOF(DATA) - less, .out = absent == 2 ? EMBED_NULL : &info};
        Ads.parse_read_device_info(ads_work);
        TEST_ASSERT_EQUAL(whole, AdsV.ok);
        AdsV.parse_add_notification_args = (AdsParseAddNotificationArgs){.data = data,
                                                                         .data_len = 8u - less,
                                                                         .result = absent == 2 ? EMBED_NULL : &result,
                                                                         .handle = absent == 4 ? EMBED_NULL : &handle};
        Ads.parse_add_notification(ads_work);
        TEST_ASSERT_EQUAL(absent == 0, AdsV.ok);
        AdsV.parse_notification_args = (AdsParseNotificationArgs){
            .data = data, .data_len = 8u - less, .on_sample = absent == 2 ? EMBED_NULL : on_sample};
        Ads.parse_notification(ads_work);
        TEST_ASSERT_EQUAL(whole, AdsV.ok);
    }
}

// A notification that ends inside a stamp, or inside the head of a sample, is an error.
void test_a_notification_that_ends_early_is_refused(void)
{
    static const embed_u8 WHOLE[29] = {
        0x19, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,                         // 25 octets follow, one stamp
        0x00, 0x80, 0x3E, 0xD5, 0xDE, 0xB1, 0x9D, 0x01, 0x01, 0x00, 0x00, 0x00, // one sample
        0x0A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x11,                   // handle 10, one octet
    };
    embed_u8 cut[EMBED_SIZEOF(WHOLE)];
    for (embed_word len = 8u; len <= EMBED_SIZEOF(WHOLE); len++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cut, .src = WHOLE, .bytes = len);
        cut[0] = (embed_u8)(len - 4u); // the length field agrees with the octets
        g_calls = 0;
        AdsV.parse_notification_args = (AdsParseNotificationArgs){.data = cut, .data_len = len, .on_sample = on_sample};
        Ads.parse_notification(ads_work);
        TEST_ASSERT_EQUAL(len == EMBED_SIZEOF(WHOLE), AdsV.ok);
        TEST_ASSERT_EQUAL_UINT32(len == EMBED_SIZEOF(WHOLE) ? 1u : 0u, g_calls);
    }
}
