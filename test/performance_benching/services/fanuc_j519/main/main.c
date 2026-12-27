// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the FANUC Stream Motion / option J519 UDP codec
// (services/machine_tool/fanuc_j519): builders and parsers for the PC->robot Motion Command and the robot->PC
// Robot Status and Ack packets - straight-line field packing at fixed offsets (integers
// little-endian via shared/endian.h, floats moved through a embed_u32 with memcpy), pure
// (no sockets, no heap). Worked pattern follows performance_benching/device/modbus (a pure protocol codec with no
// hardware involved). Thus every call here exercises the real production code path. There is no
// hardware to stub (Stream Motion is a plain UDP payload codec - the caller owns the socket).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/fanuc_j519 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/machine_tool/fanuc_j519/fanuc_j519.h"

void dbench_run(void)
{
    // Motion Command (PC -> robot, 64 octets): realistic joint setpoints, mirrors
    // test/test_fanuc_j519's make_motion() sample data.
    static J519MotionCommand cmd;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cmd), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(cmd)));
    cmd.version_no = 1;
    cmd.sequence_no = 0x11223344;
    cmd.last_data = 0;
    cmd.read_io_type = (embed_u8)J519_IO_DI;
    cmd.read_io_index = 0x0102;
    cmd.read_io_mask = 0x0304;
    cmd.data_style = (embed_u8)J519_STYLE_JOINT;
    cmd.write_io_type = (embed_u8)J519_IO_DO;
    cmd.write_io_index = 0x0506;
    cmd.write_io_mask = 0x0708;
    cmd.write_io_value = 0x090A;
    for (int i = 0; i < PROTOCORE_J519_AXES; i++)
    {
        cmd.joint_data[i] = (float)i;
    }
    cmd.joint_data[0] = 1.0f;
    cmd.joint_data[1] = -2.5f;

    // Robot Status (robot -> PC, 132 octets): mirrors test/test_fanuc_j519's make_status().
    static J519RobotStatus st;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&st), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(st)));
    st.version_no = 1;
    st.sequence_no = 0x55667788;
    st.status = J519_STATUS_READY | J519_STATUS_SYSRDY;
    st.read_io_type = (embed_u8)J519_IO_RO;
    st.read_io_index = 0x1112;
    st.read_io_mask = 0x1314;
    st.read_io_value = 0x1516;
    st.time_stamp = 0x99AABBCC;
    for (int i = 0; i < PROTOCORE_J519_AXES; i++)
    {
        st.cartesian_pose[i] = (float)(100 + i);
        st.joint_pose[i] = (float)(200 + i);
        st.motor_current[i] = (float)(300 + i);
    }

    // Ack (robot -> PC, 184 octets): mirrors test/test_fanuc_j519's make_ack() (largest packet -
    // two 20-entry float tables).
    static J519Ack ack;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&ack), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(ack)));
    ack.version_no = 1;
    ack.axis_no = 6;
    ack.threshold_type = (embed_u32)J519_THR_JERK;
    ack.max_cart_speed = 2000;
    ack.unknown0 = 0xDEADBEEF;
    for (int i = 0; i < PROTOCORE_J519_THRESHOLDS; i++)
    {
        ack.threshold_no_load[i] = (float)i;
        ack.threshold_max_load[i] = (float)(1000 + i);
    }

    static embed_u8 motion_buf[PROTOCORE_J519_LEN_MOTION];
    static embed_u8 status_buf[PROTOCORE_J519_LEN_STATUS];
    static embed_u8 ack_buf[PROTOCORE_J519_LEN_ACK];
    protocore_j519_build_motion(motion_buf, EMBED_SIZEOF(motion_buf), &cmd);
    protocore_j519_build_status(status_buf, EMBED_SIZEOF(status_buf), &st);
    protocore_j519_build_ack(ack_buf, EMBED_SIZEOF(ack_buf), &ack);

    static J519MotionCommand got_cmd;
    static J519RobotStatus got_st;
    static J519Ack got_ack;

    for (;;)
    {
        DBENCH_BANNER("fanuc_j519");
        volatile embed_word sink = 0;
        volatile embed_bool ok = EMBED_FALSE;

        DBENCH_OP("protocore_j519_build_motion", 100000,
                  sink += protocore_j519_build_motion(motion_buf, EMBED_SIZEOF(motion_buf), &cmd));
        DBENCH_OP("protocore_j519_parse_motion", 100000,
                  ok = protocore_j519_parse_motion(motion_buf, EMBED_SIZEOF(motion_buf), &got_cmd));
        DBENCH_OP("protocore_j519_build_status", 50000,
                  sink += protocore_j519_build_status(status_buf, EMBED_SIZEOF(status_buf), &st));
        DBENCH_OP("protocore_j519_parse_status", 50000,
                  ok = protocore_j519_parse_status(status_buf, EMBED_SIZEOF(status_buf), &got_st));
        DBENCH_OP("protocore_j519_build_ack", 20000,
                  sink += protocore_j519_build_ack(ack_buf, EMBED_SIZEOF(ack_buf), &ack));
        DBENCH_OP("protocore_j519_parse_ack", 20000,
                  ok = protocore_j519_parse_ack(ack_buf, EMBED_SIZEOF(ack_buf), &got_ack));

        (void)sink;
        (void)ok;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("fanuc_j519")
