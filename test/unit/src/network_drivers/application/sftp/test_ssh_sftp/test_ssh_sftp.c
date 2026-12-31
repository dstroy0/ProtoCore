// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the SFTP version 3 wire codec (network_drivers/application/sftp/sftp.h).
//
// The draft draft-ietf-secsh-filexfer-02 sec 3 states the framing in one sentence. The length is the length of the data
// area, and does not include the length field itself. Every packet that this module builds depends on that arithmetic.
// An SFTP peer reads the boundary of the next packet from it. A length that is off by four puts the whole stream out of
// step.
//
// Thus the main case is test_packet_length_excludes_the_length_field. It checks a SSH_FXP_VERSION packet, whose payload
// sec 4 fixes at exactly five octets.
//
// The other cases use the published constants of the draft. They are the sec 3 packet types, the sec 5 ATTRS flag bits
// and field order, the sec 6.3 pflags, and the sec 7 status codes and layouts. They also use the POSIX.1 permission
// bits for the mode column of the longname.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/sftp/sftp/sftp.h"

#include <unity.h>

static embed_u8 sftp_work[16]; // the borrow an entry takes; Sftp never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// Sec 3: "uint32 length / byte type / byte[length - 1] data payload". Sec 4 gives SSH_FXP_VERSION a single uint32 body.
// Thus its data area is 1 (type) + 4 (version) = 5 octets, and the whole packet is 4 + 5 = 9. A length field of 9 is
// the count with itself, which the draft forbids.
void test_packet_length_excludes_the_length_field(void)
{
    embed_u8 out[32];
    SftpV.build_version_args.version = PROTOCORE_SFTP_VERSION;
    SftpV.build_version_args.out = out;
    SftpV.build_version_args.cap = EMBED_SIZEOF(out);
    Sftp.build_version(sftp_work);
    embed_word n = SftpV.n;
    TEST_ASSERT_EQUAL_size_t(9, n);

    static const embed_u8 WANT[9] = {
        0x00, 0x00, 0x00, 0x05, // length = the 5 octets of data that follow
        0x02,                   // SSH_FXP_VERSION
        0x00, 0x00, 0x00, 0x03  // version 3
    };
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, EMBED_SIZEOF(WANT));

    // Stated the other way: the length field is always the total minus the four it sits in.
    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = out;
    SftpV.rd_init_args.len = n;
    Sftp.rd_init(sftp_work);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), SftpV.u32);
}

// sec 3 lists the packet type numbers, sec 7 the status codes, sec 5 the ATTRS flag bits and
// sec 6.3 the SSH_FXP_OPEN pflags. Every one of these is a value a peer decodes by number.
void test_protocol_constants(void)
{
    TEST_ASSERT_EQUAL_UINT32(3, PROTOCORE_SFTP_VERSION);

    TEST_ASSERT_EQUAL_UINT8(1, PROTOCORE_SSH_FXP_INIT);
    TEST_ASSERT_EQUAL_UINT8(2, PROTOCORE_SSH_FXP_VERSION);
    TEST_ASSERT_EQUAL_UINT8(3, PROTOCORE_SSH_FXP_OPEN);
    TEST_ASSERT_EQUAL_UINT8(4, PROTOCORE_SSH_FXP_CLOSE);
    TEST_ASSERT_EQUAL_UINT8(5, PROTOCORE_SSH_FXP_READ);
    TEST_ASSERT_EQUAL_UINT8(6, PROTOCORE_SSH_FXP_WRITE);
    TEST_ASSERT_EQUAL_UINT8(7, PROTOCORE_SSH_FXP_LSTAT);
    TEST_ASSERT_EQUAL_UINT8(8, PROTOCORE_SSH_FXP_FSTAT);
    TEST_ASSERT_EQUAL_UINT8(9, PROTOCORE_SSH_FXP_SETSTAT);
    TEST_ASSERT_EQUAL_UINT8(10, PROTOCORE_SSH_FXP_FSETSTAT);
    TEST_ASSERT_EQUAL_UINT8(11, PROTOCORE_SSH_FXP_OPENDIR);
    TEST_ASSERT_EQUAL_UINT8(12, PROTOCORE_SSH_FXP_READDIR);
    TEST_ASSERT_EQUAL_UINT8(13, PROTOCORE_SSH_FXP_REMOVE);
    TEST_ASSERT_EQUAL_UINT8(14, PROTOCORE_SSH_FXP_MKDIR);
    TEST_ASSERT_EQUAL_UINT8(15, PROTOCORE_SSH_FXP_RMDIR);
    TEST_ASSERT_EQUAL_UINT8(16, PROTOCORE_SSH_FXP_REALPATH);
    TEST_ASSERT_EQUAL_UINT8(17, PROTOCORE_SSH_FXP_STAT);
    TEST_ASSERT_EQUAL_UINT8(18, PROTOCORE_SSH_FXP_RENAME);
    TEST_ASSERT_EQUAL_UINT8(101, PROTOCORE_SSH_FXP_STATUS);
    TEST_ASSERT_EQUAL_UINT8(102, PROTOCORE_SSH_FXP_HANDLE);
    TEST_ASSERT_EQUAL_UINT8(103, PROTOCORE_SSH_FXP_DATA);
    TEST_ASSERT_EQUAL_UINT8(104, PROTOCORE_SSH_FXP_NAME);
    TEST_ASSERT_EQUAL_UINT8(105, PROTOCORE_SSH_FXP_ATTRS);

    TEST_ASSERT_EQUAL_UINT32(0, PROTOCORE_SSH_FX_OK);
    TEST_ASSERT_EQUAL_UINT32(1, PROTOCORE_SSH_FX_EOF);
    TEST_ASSERT_EQUAL_UINT32(2, PROTOCORE_SSH_FX_NO_SUCH_FILE);
    TEST_ASSERT_EQUAL_UINT32(3, PROTOCORE_SSH_FX_PERMISSION_DENIED);
    TEST_ASSERT_EQUAL_UINT32(4, PROTOCORE_SSH_FX_FAILURE);
    TEST_ASSERT_EQUAL_UINT32(5, PROTOCORE_SSH_FX_BAD_MESSAGE);
    TEST_ASSERT_EQUAL_UINT32(8, PROTOCORE_SSH_FX_OP_UNSUPPORTED);

    TEST_ASSERT_EQUAL_HEX32(0x00000001u, PROTOCORE_SSH_FILEXFER_ATTR_SIZE);
    TEST_ASSERT_EQUAL_HEX32(0x00000002u, PROTOCORE_SSH_FILEXFER_ATTR_UIDGID);
    TEST_ASSERT_EQUAL_HEX32(0x00000004u, PROTOCORE_SSH_FILEXFER_ATTR_PERMS);
    TEST_ASSERT_EQUAL_HEX32(0x00000008u, PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME);
    TEST_ASSERT_EQUAL_HEX32(0x80000000u, PROTOCORE_SSH_FILEXFER_ATTR_EXTENDED);

    TEST_ASSERT_EQUAL_HEX32(0x00000001u, PROTOCORE_SSH_FXF_READ);
    TEST_ASSERT_EQUAL_HEX32(0x00000002u, PROTOCORE_SSH_FXF_WRITE);
    TEST_ASSERT_EQUAL_HEX32(0x00000004u, PROTOCORE_SSH_FXF_APPEND);
    TEST_ASSERT_EQUAL_HEX32(0x00000008u, PROTOCORE_SSH_FXF_CREAT);
    TEST_ASSERT_EQUAL_HEX32(0x00000010u, PROTOCORE_SSH_FXF_TRUNC);
    TEST_ASSERT_EQUAL_HEX32(0x00000020u, PROTOCORE_SSH_FXF_EXCL);
}

// Sec 7: "uint32 id / uint32 error/status code / string error message / string language tag".
// Octet by octet, with id 7 and SSH_FX_NO_SUCH_FILE:
//
// ```
//   00 00 00 13   length = 19 = 1 type + 4 id + 4 code + (4+2) message + (4+0) language tag
//   65            SSH_FXP_STATUS = 101
//   00 00 00 07   id
//   00 00 00 02   SSH_FX_NO_SUCH_FILE
//   00 00 00 02 6E 6F   "no"
//   00 00 00 00   the empty language tag, still a string
// ```
void test_status_response_layout(void)
{
    embed_u8 out[64];
    SftpV.build_status_args.id = 7;
    SftpV.build_status_args.code = PROTOCORE_SSH_FX_NO_SUCH_FILE;
    SftpV.build_status_args.msg = "no";
    SftpV.build_status_args.out = out;
    SftpV.build_status_args.cap = EMBED_SIZEOF(out);
    Sftp.build_status(sftp_work);
    embed_word n = SftpV.n;
    static const embed_u8 WANT[23] = {0x00, 0x00, 0x00, 0x13, 0x65, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
                                      0x02, 0x00, 0x00, 0x00, 0x02, 0x6E, 0x6F, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, n);

    // A null message is still a present, zero-length string: the language tag must follow it.
    SftpV.build_status_args.id = 1;
    SftpV.build_status_args.code = PROTOCORE_SSH_FX_OK;
    SftpV.build_status_args.msg = EMBED_NULL;
    SftpV.build_status_args.out = out;
    SftpV.build_status_args.cap = EMBED_SIZEOF(out);
    Sftp.build_status(sftp_work);
    n = SftpV.n;
    static const embed_u8 WANT_EMPTY[21] = {0x00, 0x00, 0x00, 0x11, 0x65, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT_EMPTY), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_EMPTY, out, n);
}

// Sec 7: SSH_FXP_HANDLE is "uint32 id / string handle", and SSH_FXP_DATA is "uint32 id / string data". A string is a
// uint32 count, then that many raw octets. Thus the codec carries a handle with a NUL whole, and does not cut it at the
// NUL.
void test_handle_and_data_responses(void)
{
    embed_u8 out[64];
    static const embed_u8 HANDLE[4] = {0x00, 0x01, 0x00, 0x02};
    SftpV.build_handle_args.id = 0x11223344u;
    SftpV.build_handle_args.handle = HANDLE;
    SftpV.build_handle_args.hlen = EMBED_SIZEOF(HANDLE);
    SftpV.build_handle_args.out = out;
    SftpV.build_handle_args.cap = EMBED_SIZEOF(out);
    Sftp.build_handle(sftp_work);
    embed_word n = SftpV.n;
    static const embed_u8 WANT_H[17] = {0x00, 0x00, 0x00, 0x0D, 0x66, 0x11, 0x22, 0x33, 0x44,
                                        0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT_H), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_H, out, n);

    SftpV.build_data_args.id = 2;
    SftpV.build_data_args.data = "abc";
    SftpV.build_data_args.dlen = 3;
    SftpV.build_data_args.out = out;
    SftpV.build_data_args.cap = EMBED_SIZEOF(out);
    Sftp.build_data(sftp_work);
    n = SftpV.n;
    static const embed_u8 WANT_D[16] = {0x00, 0x00, 0x00, 0x0C, 0x67, 0x00, 0x00, 0x00,
                                        0x02, 0x00, 0x00, 0x00, 0x03, 0x61, 0x62, 0x63};
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT_D), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_D, out, n);

    // With no data pointer, the octets are at their place in the answer already. The packet is the same.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xEEu, .bytes = PROTOCORE_SFTP_DATA_HEAD);
    SftpV.build_data_args.data = EMBED_NULL;
    Sftp.build_data(sftp_work);
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT_D), SftpV.n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT_D, out, EMBED_SIZEOF(WANT_D));
    for (embed_word cap = PROTOCORE_SFTP_DATA_HEAD - 1u; cap < EMBED_SIZEOF(WANT_D); cap++)
    {
        SftpV.build_data_args.cap = cap;
        Sftp.build_data(sftp_work);
        TEST_ASSERT_EQUAL_size_t(0, SftpV.n); // a cut packet is no packet
    }

    // A zero-length DATA string is the legal way to say "nothing read", not an omitted field.
    SftpV.build_data_args.id = 2;
    SftpV.build_data_args.data = "";
    SftpV.build_data_args.dlen = 0;
    SftpV.build_data_args.out = out;
    SftpV.build_data_args.cap = EMBED_SIZEOF(out);
    Sftp.build_data(sftp_work);
    n = SftpV.n;
    TEST_ASSERT_EQUAL_size_t(13, n); // 4 length + 1 type + 4 id + 4 string count
}

// Sec 5 fixes the ATTRS field order: flags, size, uid and gid, permissions, then atime and mtime. Each is present only
// if its flag bit is 1. With SIZE|PERMS set, the uid/gid pair is absent. Thus permissions must come immediately after
// the eight octets of size.
void test_attrs_field_order_and_presence(void)
{
    SftpAttrs a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    a.flags = PROTOCORE_SSH_FILEXFER_ATTR_SIZE | PROTOCORE_SSH_FILEXFER_ATTR_PERMS;
    a.size = 0x0102030405060708ULL;
    a.permissions = 0100644u; // S_IFREG | rw-r--r--, which is 33188 = 0x81A4

    embed_u8 out[64];
    SftpV.build_attrs_args.id = 3;
    SftpV.build_attrs_args.a = &a;
    SftpV.build_attrs_args.out = out;
    SftpV.build_attrs_args.cap = EMBED_SIZEOF(out);
    Sftp.build_attrs(sftp_work);
    embed_word n = SftpV.n;
    static const embed_u8 WANT[25] = {
        0x00, 0x00, 0x00, 0x15,                         // length 21
        0x69,                                           // SSH_FXP_ATTRS = 105
        0x00, 0x00, 0x00, 0x03,                         // id
        0x00, 0x00, 0x00, 0x05,                         // flags = SIZE | PERMISSIONS
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // size
        0x00, 0x00, 0x81, 0xA4                          // permissions
    };
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(WANT), n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(WANT, out, n);

    // With no flags set the blob is the flag word alone.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    a.size = 999;
    a.permissions = 0777;
    SftpV.build_attrs_args.id = 0;
    SftpV.build_attrs_args.a = &a;
    SftpV.build_attrs_args.out = out;
    SftpV.build_attrs_args.cap = EMBED_SIZEOF(out);
    Sftp.build_attrs(sftp_work);
    n = SftpV.n;
    TEST_ASSERT_EQUAL_size_t(13, n); // 4 length + 1 type + 4 id + 4 flags
}

// The ATTRS reader must land on the same values the writer emitted, for every combination of the
// flag bits the module carries.
void test_attrs_round_trip(void)
{
    static const embed_u32 FLAGS[] = {
        0,
        PROTOCORE_SSH_FILEXFER_ATTR_SIZE,
        PROTOCORE_SSH_FILEXFER_ATTR_PERMS,
        PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME,
        PROTOCORE_SSH_FILEXFER_ATTR_SIZE | PROTOCORE_SSH_FILEXFER_ATTR_PERMS,
        PROTOCORE_SSH_FILEXFER_ATTR_SIZE | PROTOCORE_SSH_FILEXFER_ATTR_UIDGID | PROTOCORE_SSH_FILEXFER_ATTR_PERMS |
            PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME,
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(FLAGS) / EMBED_SIZEOF(FLAGS[0]); i++)
    {
        SftpAttrs a;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
        a.flags = FLAGS[i];
        a.size = 0xDEADBEEFCAFEBABEULL;
        a.permissions = 0100755u;
        a.atime = 0x11111111u;
        a.mtime = 0x22222222u;

        embed_u8 buf[64];
        SftpWriter w;
        SftpV.wr_init_args.w = &w;
        SftpV.wr_init_args.out = buf;
        SftpV.wr_init_args.cap = EMBED_SIZEOF(buf);
        Sftp.wr_init(sftp_work);
        SftpV.wr_attrs_args.w = &w;
        SftpV.wr_attrs_args.a = &a;
        Sftp.wr_attrs(sftp_work);
        SftpV.wr_finish_args.w = &w;
        Sftp.wr_finish(sftp_work);
        embed_word n = SftpV.n;
        TEST_ASSERT_TRUE(n > 4);

        SftpReader r;
        SftpV.rd_init_args.r = &r;
        SftpV.rd_init_args.payload = buf + 4;
        SftpV.rd_init_args.len = n - 4;
        Sftp.rd_init(sftp_work);
        SftpAttrs got;
        SftpV.rd_attrs_args.r = &r;
        SftpV.rd_attrs_args.a = &got;
        Sftp.rd_attrs(sftp_work);
        TEST_ASSERT_TRUE(SftpV.ok);
        TEST_ASSERT_EQUAL_HEX32(FLAGS[i], got.flags);
        TEST_ASSERT_EQUAL_UINT64((FLAGS[i] & PROTOCORE_SSH_FILEXFER_ATTR_SIZE) ? a.size : 0, got.size);
        TEST_ASSERT_EQUAL_HEX32((FLAGS[i] & PROTOCORE_SSH_FILEXFER_ATTR_PERMS) ? a.permissions : 0, got.permissions);
        TEST_ASSERT_EQUAL_HEX32((FLAGS[i] & PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME) ? a.atime : 0, got.atime);
        TEST_ASSERT_EQUAL_HEX32((FLAGS[i] & PROTOCORE_SSH_FILEXFER_ATTR_ACMODTIME) ? a.mtime : 0, got.mtime);
        // The reader consumed the whole blob: it skipped no field, and read none two times.
        TEST_ASSERT_EQUAL_size_t(n - 4, r.off);
    }
}

// Sec 5: implementations SHOULD ignore extended data fields that they do not understand. The reader must walk past an
// ATTRS blob with SSH_FILEXFER_ATTR_EXTENDED. It then stops at the data after the blob, and not inside it.
void test_attrs_skips_extended_fields(void)
{
    static const embed_u8 BLOB[] = {
        0x80, 0x00, 0x00, 0x01,                         // The flags: EXTENDED | SIZE.
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A, // The size: 42.
        0x00, 0x00, 0x00, 0x01,                         // The extended_count: 1.
        0x00, 0x00, 0x00, 0x03, 'a',  '@',  'b',        // The extended_type.
        0x00, 0x00, 0x00, 0x02, 0xAA, 0xBB,             // The extended_data.
        0xC0, 0xDE                                      // The next field, which the caller reads after the blob.
    };
    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = BLOB;
    SftpV.rd_init_args.len = EMBED_SIZEOF(BLOB);
    Sftp.rd_init(sftp_work);
    SftpAttrs a;
    SftpV.rd_attrs_args.r = &r;
    SftpV.rd_attrs_args.a = &a;
    Sftp.rd_attrs(sftp_work);
    TEST_ASSERT_TRUE(SftpV.ok);
    TEST_ASSERT_EQUAL_HEX32(0x80000001u, a.flags);
    TEST_ASSERT_EQUAL_UINT64(42, a.size);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_EQUAL_HEX8(0xC0, SftpV.value);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_EQUAL_HEX8(0xDE, SftpV.value);
    TEST_ASSERT_TRUE(r.ok);
}

// sec 7: SSH_FXP_NAME is "uint32 id / uint32 count / repeats count times: string filename,
// string longname, ATTRS attrs". The single-entry builder must emit count = 1 and then exactly
// those three fields.
void test_name_response_layout(void)
{
    SftpAttrs a;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&a), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(a)));
    a.flags = PROTOCORE_SSH_FILEXFER_ATTR_PERMS;
    a.permissions = 0040755u; // S_IFDIR | rwxr-xr-x

    embed_u8 out[128];
    SftpV.build_name1_args.id = 9;
    SftpV.build_name1_args.name = "/";
    SftpV.build_name1_args.longname = "drwxr-xr-x 1 0 0 0 Jan 1 1970 /";
    SftpV.build_name1_args.a = &a;
    SftpV.build_name1_args.out = out;
    SftpV.build_name1_args.cap = EMBED_SIZEOF(out);
    Sftp.build_name1(sftp_work);
    embed_word n = SftpV.n;
    TEST_ASSERT_TRUE(n > 0);

    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = out;
    SftpV.rd_init_args.len = n;
    Sftp.rd_init(sftp_work);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), SftpV.u32);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_NAME, SftpV.value);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32(9, SftpV.u32);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32(1, SftpV.u32);

    const embed_u8 *s = EMBED_NULL;
    embed_u32 sl = 0;
    SftpV.rd_string_args.r = &r;
    SftpV.rd_string_args.out = &s;
    SftpV.rd_string_args.out_len = &sl;
    Sftp.rd_string(sftp_work);
    TEST_ASSERT_TRUE(SftpV.ok);
    TEST_ASSERT_EQUAL_UINT32(1, sl);
    TEST_ASSERT_EQUAL_HEX8('/', s[0]);
    SftpV.rd_string_args.r = &r;
    SftpV.rd_string_args.out = &s;
    SftpV.rd_string_args.out_len = &sl;
    Sftp.rd_string(sftp_work);
    TEST_ASSERT_TRUE(SftpV.ok);
    TEST_ASSERT_EQUAL_UINT32(
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("drwxr-xr-x 1 0 0 0 Jan 1 1970 /"), .cap = MMGR_CARCER_MAX),
        sl);

    SftpAttrs got;
    SftpV.rd_attrs_args.r = &r;
    SftpV.rd_attrs_args.a = &got;
    Sftp.rd_attrs(sftp_work);
    TEST_ASSERT_TRUE(SftpV.ok);
    TEST_ASSERT_EQUAL_HEX32(PROTOCORE_SSH_FILEXFER_ATTR_PERMS, got.flags);
    TEST_ASSERT_EQUAL_HEX32(0040755u, got.permissions);
    TEST_ASSERT_EQUAL_size_t(n, r.off); // the packet ends exactly where its length said
}

// The framer sees the stream one read at a time. Fewer than four octets give "need more". A complete prefix gives 4 +
// the declared payload.
//
// Two lengths are unparseable, and come back as PROTOCORE_WORD_MAX. One is a declared length past what the caller can
// hold. The other is a zero length, a packet with no type octet, which sec 3 does not permit. Thus the caller drops the
// connection, and does not wait forever.
void test_frame_length(void)
{
    static const embed_u8 P[] = {0x00, 0x00, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00, 0x03};

    SftpV.frame_len_args.buf = P;
    SftpV.frame_len_args.have = 0;
    SftpV.frame_len_args.max = 4096;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t(0, SftpV.n);
    SftpV.frame_len_args.buf = P;
    SftpV.frame_len_args.have = 3;
    SftpV.frame_len_args.max = 4096;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t(0, SftpV.n);
    SftpV.frame_len_args.buf = P;
    SftpV.frame_len_args.have = 4;
    SftpV.frame_len_args.max = 4096;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t(9, SftpV.n); // the prefix alone is enough
    SftpV.frame_len_args.buf = P;
    SftpV.frame_len_args.have = EMBED_SIZEOF(P);
    SftpV.frame_len_args.max = 4096;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t(9, SftpV.n);
    SftpV.frame_len_args.buf = P;
    SftpV.frame_len_args.have = EMBED_SIZEOF(P);
    SftpV.frame_len_args.max = 9;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t(9, SftpV.n); // exactly the limit

    SftpV.frame_len_args.buf = P;
    SftpV.frame_len_args.have = EMBED_SIZEOF(P);
    SftpV.frame_len_args.max = 8;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t((embed_word)-1, SftpV.n); // one short

    static const embed_u8 ZERO[4] = {0x00, 0x00, 0x00, 0x00};
    SftpV.frame_len_args.buf = ZERO;
    SftpV.frame_len_args.have = EMBED_SIZEOF(ZERO);
    SftpV.frame_len_args.max = 4096;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t((embed_word)-1, SftpV.n);

    static const embed_u8 OVERSIZE[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    SftpV.frame_len_args.buf = OVERSIZE;
    SftpV.frame_len_args.have = EMBED_SIZEOF(OVERSIZE);
    SftpV.frame_len_args.max = 34000;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t((embed_word)-1, SftpV.n);
}

// Only the reader is between a hostile packet and the parser above it. When a read runs off the end, it must stay
// failed. Every later read must return zero, and not the data past the buffer.
void test_reader_stays_failed_after_a_short_read(void)
{
    static const embed_u8 BUF[3] = {0x01, 0x02, 0x03};
    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = BUF;
    SftpV.rd_init_args.len = EMBED_SIZEOF(BUF);
    Sftp.rd_init(sftp_work);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_EQUAL_HEX8(0x01, SftpV.value);
    TEST_ASSERT_TRUE(r.ok);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32(0, SftpV.u32); // only 2 octets left
    TEST_ASSERT_FALSE(r.ok);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_EQUAL_HEX8(0, SftpV.value); // The last octet does not go out.
    SftpV.rd_u64_args.r = &r;
    Sftp.rd_u64(sftp_work);
    TEST_ASSERT_EQUAL_UINT64(0, SftpV.u64);
    TEST_ASSERT_FALSE(r.ok);

    // A u64 that needs eight octets from a seven-octet buffer fails, and consumes none.
    static const embed_u8 SEVEN[7] = {1, 2, 3, 4, 5, 6, 7};
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = SEVEN;
    SftpV.rd_init_args.len = EMBED_SIZEOF(SEVEN);
    Sftp.rd_init(sftp_work);
    SftpV.rd_u64_args.r = &r;
    Sftp.rd_u64(sftp_work);
    TEST_ASSERT_EQUAL_UINT64(0, SftpV.u64);
    TEST_ASSERT_FALSE(r.ok);
}

// A string whose declared count runs past the payload is the classic SFTP overread. The reader must refuse it on the
// count, before it gives back a pointer into the payload.
void test_reader_refuses_a_string_longer_than_the_payload(void)
{
    static const embed_u8 BAD[6] = {0x00, 0x00, 0x00, 0x10, 0xAA, 0xBB}; // declares 16, carries 2
    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = BAD;
    SftpV.rd_init_args.len = EMBED_SIZEOF(BAD);
    Sftp.rd_init(sftp_work);
    const embed_u8 *s = (const embed_u8 *)BAD;
    embed_u32 sl = 0xFFFFFFFFu;
    SftpV.rd_string_args.r = &r;
    SftpV.rd_string_args.out = &s;
    SftpV.rd_string_args.out_len = &sl;
    Sftp.rd_string(sftp_work);
    TEST_ASSERT_FALSE(SftpV.ok);
    TEST_ASSERT_FALSE(r.ok);

    // A zero-length string is legal and consumes only its count.
    static const embed_u8 EMPTY[6] = {0x00, 0x00, 0x00, 0x00, 0xC0, 0xDE};
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = EMPTY;
    SftpV.rd_init_args.len = EMBED_SIZEOF(EMPTY);
    Sftp.rd_init(sftp_work);
    SftpV.rd_string_args.r = &r;
    SftpV.rd_string_args.out = &s;
    SftpV.rd_string_args.out_len = &sl;
    Sftp.rd_string(sftp_work);
    TEST_ASSERT_TRUE(SftpV.ok);
    TEST_ASSERT_EQUAL_UINT32(0, sl);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_EQUAL_HEX8(0xC0, SftpV.value);

    // A read of an ATTRS blob out of a truncated payload fails, and does not make up fields.
    static const embed_u8 SHORT_ATTRS[6] = {0x00, 0x00, 0x00, 0x01, 0x00, 0x00}; // SIZE set, 2 of 8 octets
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = SHORT_ATTRS;
    SftpV.rd_init_args.len = EMBED_SIZEOF(SHORT_ATTRS);
    Sftp.rd_init(sftp_work);
    SftpAttrs a;
    SftpV.rd_attrs_args.r = &r;
    SftpV.rd_attrs_args.a = &a;
    Sftp.rd_attrs(sftp_work);
    TEST_ASSERT_FALSE(SftpV.ok);
}

// A packet that does not fit reports zero, and not a truncated packet. The failure stays. A writer that overflowed in
// the middle must not make a length prefix for the part that did fit.
void test_writer_overflow_is_final(void)
{
    embed_u8 small[12];
    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = small;
    SftpV.wr_init_args.cap = EMBED_SIZEOF(small);
    Sftp.wr_init(sftp_work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_DATA;
    Sftp.wr_u8(sftp_work); // 4 reserved + 1 = 5
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = 1;
    Sftp.wr_u32(sftp_work); // 9
    TEST_ASSERT_FALSE(w.ovf);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = 2;
    Sftp.wr_u32(sftp_work); // would reach 13 > 12
    TEST_ASSERT_TRUE(w.ovf);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = 0;
    Sftp.wr_u8(sftp_work); // still refused once failed
    SftpV.wr_finish_args.w = &w;
    Sftp.wr_finish(sftp_work);
    TEST_ASSERT_EQUAL_size_t(0, SftpV.n);

    // A buffer too small even for the length prefix fails at init.
    embed_u8 tiny[3];
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = tiny;
    SftpV.wr_init_args.cap = EMBED_SIZEOF(tiny);
    Sftp.wr_init(sftp_work);
    TEST_ASSERT_TRUE(w.ovf);
    SftpV.wr_finish_args.w = &w;
    Sftp.wr_finish(sftp_work);
    TEST_ASSERT_EQUAL_size_t(0, SftpV.n);

    // Every builder has that rule: a nine-octet VERSION packet needs nine octets.
    embed_u8 out[16];
    SftpV.build_version_args.version = PROTOCORE_SFTP_VERSION;
    SftpV.build_version_args.out = out;
    SftpV.build_version_args.cap = 8;
    Sftp.build_version(sftp_work);
    TEST_ASSERT_EQUAL_size_t(0, SftpV.n);
    SftpV.build_version_args.version = PROTOCORE_SFTP_VERSION;
    SftpV.build_version_args.out = out;
    SftpV.build_version_args.cap = 9;
    Sftp.build_version(sftp_work);
    TEST_ASSERT_EQUAL_size_t(9, SftpV.n);
    SftpV.build_status_args.id = 1;
    SftpV.build_status_args.code = 0;
    SftpV.build_status_args.msg = "msg";
    SftpV.build_status_args.out = out;
    SftpV.build_status_args.cap = 10;
    Sftp.build_status(sftp_work);
    TEST_ASSERT_EQUAL_size_t(0, SftpV.n);
    SftpV.build_data_args.id = 1;
    SftpV.build_data_args.data = "abcdefgh";
    SftpV.build_data_args.dlen = 8;
    SftpV.build_data_args.out = out;
    SftpV.build_data_args.cap = 16;
    Sftp.build_data(sftp_work);
    TEST_ASSERT_EQUAL_size_t(0, SftpV.n);
}

// Each kind of field fails at the end of the buffer, and changes no octet of it. A field of eight octets that comes
// after a failure fails too.
void test_each_field_stops_at_the_end_of_the_buffer(void)
{
    embed_u8 out[12];
    SftpWriter w;
    for (unsigned kind = 0u; kind < 3u; kind++)
    {
        const embed_word cap = kind == 0u ? 4u : 11u; // an octet fits none, and eight octets need twelve
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xA5u, .bytes = EMBED_SIZEOF(out));
        SftpV.wr_init_args.w = &w;
        SftpV.wr_init_args.out = out;
        SftpV.wr_init_args.cap = cap;
        Sftp.wr_init(sftp_work);
        TEST_ASSERT_FALSE(w.ovf);
        if (kind == 0u)
        {
            SftpV.wr_u8_args.w = &w;
            SftpV.wr_u8_args.v = 1u;
            Sftp.wr_u8(sftp_work);
        }
        else
        {
            SftpV.wr_u64_args.w = &w;
            SftpV.wr_u64_args.v = 0x0102030405060708u;
            Sftp.wr_u64(sftp_work);
        }
        TEST_ASSERT_TRUE(w.ovf);
        SftpV.wr_u64_args.w = &w;
        Sftp.wr_u64(sftp_work);
        TEST_ASSERT_EACH_EQUAL_HEX8(0xA5u, out + 4, EMBED_SIZEOF(out) - 4u);
    }
}

// The count of the extended fields is larger than the fields. The reader stops at the end of the payload.
void test_attrs_with_fewer_extended_fields_than_their_count(void)
{
    static const embed_u8 BLOB[] = {0x80, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 1, 'a', 0, 0, 0, 1, 'b'};
    SftpReader r;
    SftpAttrs a;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = BLOB;
    SftpV.rd_init_args.len = EMBED_SIZEOF(BLOB);
    Sftp.rd_init(sftp_work);
    SftpV.rd_attrs_args.r = &r;
    SftpV.rd_attrs_args.a = &a;
    Sftp.rd_attrs(sftp_work);
    TEST_ASSERT_FALSE(SftpV.ok);
    // A payload with no octet has no field at all.
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = BLOB;
    SftpV.rd_init_args.len = 0u;
    Sftp.rd_init(sftp_work);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_FALSE(r.ok);
}

// A READDIR reply cannot know its entry count until it writes the entries. Thus the writer reserves the count, and
// fills it in later. The patch must go on the four octets that wr_pos named, and change nothing around them.
void test_patch_u32_backfills_a_reserved_count(void)
{
    embed_u8 buf[32];
    SftpWriter w;
    SftpV.wr_init_args.w = &w;
    SftpV.wr_init_args.out = buf;
    SftpV.wr_init_args.cap = EMBED_SIZEOF(buf);
    Sftp.wr_init(sftp_work);
    SftpV.wr_u8_args.w = &w;
    SftpV.wr_u8_args.v = PROTOCORE_SSH_FXP_NAME;
    Sftp.wr_u8(sftp_work);
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = 42;
    Sftp.wr_u32(sftp_work); // id
    SftpV.wr_pos_args.w = &w;
    Sftp.wr_pos(sftp_work);
    embed_word at = SftpV.n;
    SftpV.wr_u32_args.w = &w;
    SftpV.wr_u32_args.v = 0;
    Sftp.wr_u32(sftp_work); // count placeholder
    SftpV.wr_string_args.w = &w;
    SftpV.wr_string_args.s = "ab";
    SftpV.wr_string_args.n = 2;
    Sftp.wr_string(sftp_work);
    SftpV.wr_patch_u32_args.w = &w;
    SftpV.wr_patch_u32_args.at = at;
    SftpV.wr_patch_u32_args.v = 1;
    Sftp.wr_patch_u32(sftp_work);
    SftpV.wr_finish_args.w = &w;
    Sftp.wr_finish(sftp_work);
    embed_word n = SftpV.n;

    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = buf;
    SftpV.rd_init_args.len = n;
    Sftp.rd_init(sftp_work);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)(n - 4), SftpV.u32);
    SftpV.rd_u8_args.r = &r;
    Sftp.rd_u8(sftp_work);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_SSH_FXP_NAME, SftpV.value);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32(42, SftpV.u32);
    SftpV.rd_u32_args.r = &r;
    Sftp.rd_u32(sftp_work);
    TEST_ASSERT_EQUAL_UINT32(1, SftpV.u32);
    const embed_u8 *s = EMBED_NULL;
    embed_u32 sl = 0;
    SftpV.rd_string_args.r = &r;
    SftpV.rd_string_args.out = &s;
    SftpV.rd_string_args.out_len = &sl;
    Sftp.rd_string(sftp_work);
    TEST_ASSERT_TRUE(SftpV.ok);
    TEST_ASSERT_EQUAL_UINT32(2, sl);

    // A patch aimed past the buffer writes nothing.
    embed_u8 guard[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (guard), .val = (embed_u8)(0x5A), .bytes = (EMBED_SIZEOF(guard)));
    SftpWriter g;
    SftpV.wr_init_args.w = &g;
    SftpV.wr_init_args.out = guard;
    SftpV.wr_init_args.cap = EMBED_SIZEOF(guard);
    Sftp.wr_init(sftp_work);
    SftpV.wr_patch_u32_args.w = &g;
    SftpV.wr_patch_u32_args.at = 5;
    SftpV.wr_patch_u32_args.v = 0xFFFFFFFFu;
    Sftp.wr_patch_u32(sftp_work); // 5 + 4 > 8
    TEST_ASSERT_EQUAL_HEX8(0x5A, guard[5]);
    TEST_ASSERT_EQUAL_HEX8(0x5A, guard[7]);
}

// The sample longname of sec 7 begins "-rwxr-xr-x", the ls form of a regular file with POSIX mode
// 0755. Each character below comes from the POSIX.1 permission bit that it reports:
//
// ```
//   S_IRUSR 0400 S_IWUSR 0200 S_IXUSR 0100 S_IRGRP 0040 S_IWGRP 0020 S_IXGRP 0010
//   S_IROTH 0004 S_IWOTH 0002 S_IXOTH 0001
// ```
//
// Thus 0755 = r,w,x / r,-,x / r,-,x, and 0644 = r,w,- / r,-,- / r,-,-. The first character is 'd'
// for a directory, and '-' for each other type.
void test_longname_permission_column(void)
{
    struct
    {
        embed_bool dir;
        embed_u32 perms;
        const char *want;
    } static const CASES[] = {
        {EMBED_FALSE, 0755, "-rwxr-xr-x"}, // the draft's own sample line
        {EMBED_FALSE, 0644, "-rw-r--r--"}, {EMBED_FALSE, 0000, "----------"}, {EMBED_FALSE, 0777, "-rwxrwxrwx"},
        {EMBED_FALSE, 0400, "-r--------"}, {EMBED_FALSE, 0001, "---------x"}, {EMBED_TRUE, 0755, "drwxr-xr-x"},
        {EMBED_TRUE, 0000, "d---------"},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        char out[128];
        SftpV.format_longname_args.is_dir = CASES[i].dir;
        SftpV.format_longname_args.perms = CASES[i].perms;
        SftpV.format_longname_args.size = 0;
        SftpV.format_longname_args.mtime = 0;
        SftpV.format_longname_args.name = "f";
        SftpV.format_longname_args.out = out;
        SftpV.format_longname_args.cap = EMBED_SIZEOF(out);
        Sftp.format_longname(sftp_work);
        embed_word n = SftpV.n;
        TEST_ASSERT_TRUE(n > 10);
        TEST_ASSERT_EQUAL_STRING_LEN(CASES[i].want, out, 10);
        TEST_ASSERT_EQUAL_CHAR(' ', out[10]); // Sec 7: spaces separate the fields.
    }
}

// The mode column reads only the nine permission bits. Thus the file-type bits a POSIX mode carries
// above them (S_IFREG 0100000, S_IFDIR 0040000) must not leak into it.
void test_longname_ignores_the_file_type_bits(void)
{
    char reg[128];
    char dir[128];
    SftpV.format_longname_args.is_dir = EMBED_FALSE;
    SftpV.format_longname_args.perms = PROTOCORE_SFTP_S_IFREG | 0644u;
    SftpV.format_longname_args.size = 0;
    SftpV.format_longname_args.mtime = 0;
    SftpV.format_longname_args.name = "f";
    SftpV.format_longname_args.out = reg;
    SftpV.format_longname_args.cap = EMBED_SIZEOF(reg);
    Sftp.format_longname(sftp_work);
    SftpV.format_longname_args.is_dir = EMBED_TRUE;
    SftpV.format_longname_args.perms = PROTOCORE_SFTP_S_IFDIR | 0755u;
    SftpV.format_longname_args.size = 0;
    SftpV.format_longname_args.mtime = 0;
    SftpV.format_longname_args.name = "d";
    SftpV.format_longname_args.out = dir;
    SftpV.format_longname_args.cap = EMBED_SIZEOF(dir);
    Sftp.format_longname(sftp_work);
    TEST_ASSERT_EQUAL_STRING_LEN("-rw-r--r--", reg, 10);
    TEST_ASSERT_EQUAL_STRING_LEN("drwxr-xr-x", dir, 10);
    TEST_ASSERT_EQUAL_UINT32(0040000u, PROTOCORE_SFTP_S_IFDIR);
    TEST_ASSERT_EQUAL_UINT32(0100000u, PROTOCORE_SFTP_S_IFREG);
}

// sec 7 fixes the field order of the recommended longname: permissions, link count, owner, group,
// size, modification time, then the file name last. The size and the name are the two fields this
// module takes from its caller. Thus both must appear, in that order, with the name at the end.
void test_longname_carries_the_size_and_ends_with_the_name(void)
{
    char out[128];
    SftpV.format_longname_args.is_dir = EMBED_FALSE;
    SftpV.format_longname_args.perms = 0644;
    SftpV.format_longname_args.size = 348911;
    SftpV.format_longname_args.mtime = 0;
    SftpV.format_longname_args.name = "t-filexfer";
    SftpV.format_longname_args.out = out;
    SftpV.format_longname_args.cap = EMBED_SIZEOF(out);
    Sftp.format_longname(sftp_work);
    embed_word n = SftpV.n;
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = (" 348911 "), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_STRING(
        "t-filexfer", out + n - EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("t-filexfer"), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_CHAR(
        ' ', out[n - EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("t-filexfer"), .cap = MMGR_CARCER_MAX) - 1]);
}

// The field longname is a display field. Thus a short buffer clips it, and does not refuse it. Sec 7 says that clients
// SHOULD NOT parse the longname field for file attributes. An empty listing column is worse than a short one. The
// result is always NUL-terminated inside the buffer of the caller.
void test_longname_clips_to_the_buffer(void)
{
    char out[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (out), .val = (embed_u8)(0x7F), .bytes = (EMBED_SIZEOF(out)));
    SftpV.format_longname_args.is_dir = EMBED_FALSE;
    SftpV.format_longname_args.perms = 0644;
    SftpV.format_longname_args.size = 1234;
    SftpV.format_longname_args.mtime = 0;
    SftpV.format_longname_args.name = "a-long-file-name";
    SftpV.format_longname_args.out = out;
    SftpV.format_longname_args.cap = EMBED_SIZEOF(out);
    Sftp.format_longname(sftp_work);
    embed_word n = SftpV.n;
    TEST_ASSERT_TRUE(n < EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX), n);
    TEST_ASSERT_EQUAL_STRING_LEN("-rw-r--", out, n < 7 ? n : 7);
}

// A sum with the length wraps in 32 bits, and the reader must refuse it on each target.
void test_a_length_near_two_to_the_32_is_refused(void)
{
    static const embed_u8 WRAPS[8] = {0xFF, 0xFF, 0xFF, 0xFC, 0x01, 0x02, 0x03, 0x04};
    SftpReader r;
    SftpV.rd_init_args.r = &r;
    SftpV.rd_init_args.payload = WRAPS;
    SftpV.rd_init_args.len = EMBED_SIZEOF(WRAPS);
    Sftp.rd_init(sftp_work);
    const embed_u8 *text = EMBED_NULL;
    embed_u32 text_len = 0u;
    SftpV.rd_string_args.r = &r;
    SftpV.rd_string_args.out = &text;
    SftpV.rd_string_args.out_len = &text_len;
    Sftp.rd_string(sftp_work);
    TEST_ASSERT_FALSE(SftpV.ok);
    TEST_ASSERT_NULL(text);

    SftpV.frame_len_args.buf = WRAPS;
    SftpV.frame_len_args.have = EMBED_SIZEOF(WRAPS);
    SftpV.frame_len_args.max = 4096u;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t((embed_word)-1, SftpV.n);
    // A limit that cannot hold the length field holds no packet
    SftpV.frame_len_args.max = 3u;
    Sftp.frame_len(sftp_work);
    TEST_ASSERT_EQUAL_size_t((embed_word)-1, SftpV.n);
}
