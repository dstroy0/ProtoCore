// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/dnc/dnc/dnc.h"
#include "services/machine_tool/dnc/dnc_stream/dnc_stream.h"

#include <unity.h>

void setUp()
{
}
void tearDown()
{
}

typedef struct
{
    DncDecoder dec;
    char lines[16][PROTOCORE_DNC_LINE_MAX + 1];
    int nlines;
    int prog_start, prog_end;
    embed_word bytes_sent;

    embed_bool xoff_pending;
    embed_word xoff_threshold;
    int xon_countdown;
    embed_bool paused_seen;
    embed_bool fail_send;
    embed_bool never_xon;
    embed_bool fail_recv_after_xoff;
    int send_calls;
    int fail_send_at;
    long recv_calls;
    embed_bool fail_recv;
} MockCtrl;

static void mock_init(MockCtrl *m, DncCode code)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(*m)));
    protocore_dnc_decode_init(&m->dec, code);
}

static int mock_send(void *c, const embed_u8 *d, embed_word len)
{
    MockCtrl *m = (MockCtrl *)c;
    m->send_calls++;
    if (m->fail_send || (m->fail_send_at && m->send_calls == m->fail_send_at))
    {
        return -1;
    }
    m->bytes_sent += len;
    for (embed_word k = 0; k < len; k++)
    {
        DncEvent ev = protocore_dnc_decode_feed(&m->dec, d[k]);
        if (ev == DNC_EV_LINE && m->nlines < 16)
        {
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = (m->lines[m->nlines]), .src = (m->dec.line),
                       .cap = MMGR_CARCER_MAX);
            m->nlines++;
        }
        else if (ev == DNC_EV_PROG_START)
        {
            m->prog_start++;
        }
        else if (ev == DNC_EV_PROG_END)
        {
            m->prog_end++;
        }
    }
    return (int)len;
}

static int mock_recv(void *c, embed_u8 *buf, embed_word cap)
{
    MockCtrl *m = (MockCtrl *)c;
    if (cap == 0)
    {
        return 0;
    }
    m->recv_calls++;
    if (m->fail_recv || (m->fail_recv_after_xoff && m->paused_seen))
    {
        return -1;
    }
    if (m->xoff_pending && m->bytes_sent >= m->xoff_threshold)
    {
        m->xoff_pending = EMBED_FALSE;
        m->paused_seen = EMBED_TRUE;
        if (!m->never_xon)
        {
            m->xon_countdown = 3;
        }
        buf[0] = (embed_u8)DNC_XOFF;
        return 1;
    }
    if (m->xon_countdown > 0)
    {
        if (--m->xon_countdown == 0)
        {
            buf[0] = (embed_u8)DNC_XON;
            return 1;
        }
        return 0;
    }
    return 0;
}

static DncCfg iso_cfg()
{
    DncCfg c;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&c), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(c)));
    c.code = DNC_CODE_ISO;
    return c;
}

void test_iso_roundtrip()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    DncCfg cfg = iso_cfg();
    const char *prog = "N10 G0 X1 Y2\nN20 G1 X3 F100\nM30";

    TEST_ASSERT_EQUAL_INT(DNC_STREAM_OK,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(1, m.prog_start);
    TEST_ASSERT_EQUAL_INT(1, m.prog_end);
    TEST_ASSERT_EQUAL_INT(3, m.nlines);
    TEST_ASSERT_EQUAL_STRING("N10 G0 X1 Y2", m.lines[0]);
    TEST_ASSERT_EQUAL_STRING("N20 G1 X3 F100", m.lines[1]);
    TEST_ASSERT_EQUAL_STRING("M30", m.lines[2]);
}

void test_eia_roundtrip()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_EIA);
    DncCfg cfg = iso_cfg();
    cfg.code = DNC_CODE_EIA;
    const char *prog = "N10 G0 X1\nN20 M30";

    TEST_ASSERT_EQUAL_INT(DNC_STREAM_OK,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(1, m.prog_start);
    TEST_ASSERT_EQUAL_INT(1, m.prog_end);
    TEST_ASSERT_EQUAL_INT(2, m.nlines);
    TEST_ASSERT_EQUAL_STRING("N10 G0 X1", m.lines[0]);
    TEST_ASSERT_EQUAL_STRING("N20 M30", m.lines[1]);
}

void test_crlf_and_parity()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    DncCfg cfg = iso_cfg();
    cfg.crlf = EMBED_TRUE;
    cfg.even_parity = EMBED_TRUE;
    const char *prog = "G90\nG0 X0";

    TEST_ASSERT_EQUAL_INT(DNC_STREAM_OK,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(2, m.nlines);
    TEST_ASSERT_EQUAL_STRING("G90", m.lines[0]);
    TEST_ASSERT_EQUAL_STRING("G0 X0", m.lines[1]);
}

void test_xoff_pacing()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    m.xoff_pending = EMBED_TRUE;
    m.xoff_threshold = 8;
    DncCfg cfg = iso_cfg();
    const char *prog = "N10 G0 X1\nN20 G1 X2\nN30 M30";

    TEST_ASSERT_EQUAL_INT(DNC_STREAM_OK,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &m));
    TEST_ASSERT_TRUE(m.paused_seen);
    TEST_ASSERT_EQUAL_INT(3, m.nlines);
    TEST_ASSERT_EQUAL_STRING("N30 M30", m.lines[2]);
}

void test_leader_trailer()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    DncCfg cfg = iso_cfg();
    cfg.leader_len = 8;
    const char *prog = "M30";

    embed_word plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX);
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_OK, dnc_stream(&cfg, prog, plen, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(1, m.nlines);
    TEST_ASSERT_EQUAL_STRING("M30", m.lines[0]);

    TEST_ASSERT_GREATER_OR_EQUAL(16u, m.bytes_sent);
}

void test_empty_program()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    DncCfg cfg = iso_cfg();
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_OK, dnc_stream(&cfg, "", 0, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(1, m.prog_start);
    TEST_ASSERT_EQUAL_INT(1, m.prog_end);
    TEST_ASSERT_EQUAL_INT(0, m.nlines);
}

void test_encode_error()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_EIA);
    DncCfg cfg = iso_cfg();
    cfg.code = DNC_CODE_EIA;
    const char *prog = "N10 x1";
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_ENCODE,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &m));
}

void test_io_error_and_args()
{
    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    m.fail_send = EMBED_TRUE;
    DncCfg cfg = iso_cfg();
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO, dnc_stream(&cfg, "M30", 3, mock_send, mock_recv, &m));

    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_ARG, dnc_stream(EMBED_NULL, "M30", 3, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_ARG, dnc_stream(&cfg, EMBED_NULL, 3, mock_send, mock_recv, &m));
}

void test_null_send_or_recv_rejected()
{

    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    DncCfg cfg = iso_cfg();
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_ARG, dnc_stream(&cfg, "M30", 3, EMBED_NULL, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_ARG, dnc_stream(&cfg, "M30", 3, mock_send, EMBED_NULL, &m));
    TEST_ASSERT_EQUAL_INT(0, m.send_calls);
}

void test_reverse_channel_error_fails_the_stream()
{

    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    m.fail_recv = EMBED_TRUE;
    DncCfg cfg = iso_cfg();
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO, dnc_stream(&cfg, "M30", 3, mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(0, m.send_calls);
}

void test_xoff_never_released_gives_up()
{

    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    m.xoff_pending = EMBED_TRUE;
    m.xoff_threshold = 0;
    m.never_xon = EMBED_TRUE;
    DncCfg cfg = iso_cfg();
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO, dnc_stream(&cfg, "M30", 3, mock_send, mock_recv, &m));
    TEST_ASSERT_TRUE(m.paused_seen);
    TEST_ASSERT_TRUE(m.recv_calls > PROTOCORE_DNC_XOFF_MAX_POLLS);
}

void test_reverse_channel_error_while_paused()
{

    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    m.xoff_pending = EMBED_TRUE;
    m.xoff_threshold = 0;
    m.never_xon = EMBED_TRUE;
    m.fail_recv_after_xoff = EMBED_TRUE;
    DncCfg cfg = iso_cfg();
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO, dnc_stream(&cfg, "M30", 3, mock_send, mock_recv, &m));
    TEST_ASSERT_TRUE(m.paused_seen);
    TEST_ASSERT_TRUE(m.recv_calls < PROTOCORE_DNC_XOFF_MAX_POLLS);
}

void test_send_failure_at_each_stage()
{
    DncCfg cfg = iso_cfg();
    const char *prog = "M30";

    MockCtrl leader;
    mock_init(&leader, DNC_CODE_ISO);
    cfg.leader_len = 8;
    leader.fail_send_at = 1;
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &leader));
    TEST_ASSERT_EQUAL_INT(1, leader.send_calls);

    cfg.leader_len = 0;
    MockCtrl block;
    mock_init(&block, DNC_CODE_ISO);
    block.fail_send_at = 2;
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &block));
    TEST_ASSERT_EQUAL_INT(1, block.prog_start);
    TEST_ASSERT_EQUAL_INT(0, block.nlines);

    MockCtrl endmark;
    mock_init(&endmark, DNC_CODE_ISO);
    endmark.fail_send_at = 3;
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &endmark));
    TEST_ASSERT_EQUAL_INT(1, endmark.nlines);
    TEST_ASSERT_EQUAL_INT(0, endmark.prog_end);

    cfg.leader_len = 8;
    MockCtrl trailer;
    mock_init(&trailer, DNC_CODE_ISO);
    trailer.fail_send_at = 5;
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_ERR_IO,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &trailer));
    TEST_ASSERT_EQUAL_INT(1, trailer.prog_start);
    TEST_ASSERT_EQUAL_INT(1, trailer.prog_end);
    TEST_ASSERT_EQUAL_INT(5, trailer.send_calls);
}

void test_blank_lines_and_crlf_source()
{

    MockCtrl m;
    mock_init(&m, DNC_CODE_ISO);
    DncCfg cfg = iso_cfg();
    const char *prog = "G90\r\nG0 X0\n\nM30";
    TEST_ASSERT_EQUAL_INT(DNC_STREAM_OK,
                          dnc_stream(&cfg, prog,
                                     EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (prog), .cap = MMGR_CARCER_MAX),
                                     mock_send, mock_recv, &m));
    TEST_ASSERT_EQUAL_INT(3, m.nlines);
    TEST_ASSERT_EQUAL_STRING("G90", m.lines[0]);
    TEST_ASSERT_EQUAL_STRING("G0 X0", m.lines[1]);
    TEST_ASSERT_EQUAL_STRING("M30", m.lines[2]);
}
