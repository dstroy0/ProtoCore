// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the panic decoder (server/core/exc_decoder.h).
//
// Two published formats govern this module. The input is the ESP-IDF panic dump. The Espressif "Fatal Errors" API
// guide prints its exact shape: the "Guru Meditation Error: Core N panic'ed (Cause)." line, the register dump that
// names PC and EXCVADDR, and the "Backtrace:" line of pc:sp pairs. The output is JSON. Thus RFC 8259 sec 4 sets the
// object form. Sec 7 sets the characters inside a string that MUST have an escape.
//
// test_espressif_published_panic is the most important case. The input is the example dump of that guide,
// character for character. Thus the decoder takes out the fields that a real part prints, and not the fields of a
// sample written by hand.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/core/exc_decoder/exc_decoder.h"
#include "test/core_setup/hal/host/host_platform.h" // the stored crash image: protocore_host_set_crashdump and the rest

#include <unity.h>

static embed_u8 exc_decoder_work[16]; // the borrow an entry takes; Exc never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// The ESP-IDF "Fatal Errors" guide's own IllegalInstruction example, reproduced verbatim.
static const char *const PANIC =
    "Guru Meditation Error: Core 0 panic'ed (IllegalInstruction). Exception was unhandled.\n"
    "\n"
    "Core 0 register dump:\n"
    "PC      : 0x400e14ed  PS      : 0x00060030  A0      : 0x800d0805  A1      : 0x3ffb5030\n"
    "A2      : 0x00000000  A3      : 0x00000001  A4      : 0x00000001  A5      : 0x3ffb50dc\n"
    "A6      : 0x00000000  A7      : 0x00000001  A8      : 0x00000000  A9      : 0x3ffb5000\n"
    "A10     : 0x00000000  A11     : 0x3ffb2bac  A12     : 0x40082d1c  A13     : 0x06ff1ff8\n"
    "A14     : 0x3ffb7078  A15     : 0x00000000  SAR     : 0x00000014  EXCCAUSE: 0x0000001d\n"
    "EXCVADDR: 0x00000000  LBEG    : 0x4000c46c  LEND    : 0x4000c477  LCOUNT  : 0xffffffff\n"
    "\n"
    "Backtrace: 0x400e14ed:0x3ffb5030 0x400d0802:0x3ffb5050\n";

static ExcInfo g_info;
static char g_json[1024];

static embed_bool decode(const char *text)
{
    ExcV.parse_args.text = text;
    ExcV.parse_args.info = &g_info;
    Exc.parse(exc_decoder_work);
    return ExcV.ok;
}

static const char *serialize(embed_word cap)
{
    ExcV.parse_args.info = &g_info;
    ExcV.out_args.out = g_json;
    ExcV.out_args.cap = cap;
    Exc.json(exc_decoder_work);
    return g_json;
}

void test_espressif_published_panic(void)
{
    TEST_ASSERT_TRUE(decode(PANIC));
    TEST_ASSERT_EQUAL_INT(0, g_info.core);
    TEST_ASSERT_EQUAL_STRING("IllegalInstruction", g_info.cause);
    TEST_ASSERT_EQUAL_HEX32(0x400e14edu, g_info.pc);
    TEST_ASSERT_TRUE(g_info.has_excvaddr); // the field is present, and its value is zero
    TEST_ASSERT_EQUAL_HEX32(0u, g_info.excvaddr);
    TEST_ASSERT_EQUAL_size_t(2u, g_info.frame_count);
    TEST_ASSERT_EQUAL_HEX32(0x400e14edu, g_info.frames[0].pc);
    TEST_ASSERT_EQUAL_HEX32(0x3ffb5030u, g_info.frames[0].sp);
    TEST_ASSERT_EQUAL_HEX32(0x400d0802u, g_info.frames[1].pc);
    TEST_ASSERT_EQUAL_HEX32(0x3ffb5050u, g_info.frames[1].sp);
}

// RFC 8259 sec 4: an object is members separated by ',', each a string name, ':', then a value.
// Each address is a string, with a fixed eight hex digits. Thus the panel that reads a 32-bit value above 2^31 has no
// problem with the range of a JSON number.
void test_json_of_the_published_panic(void)
{
    TEST_ASSERT_TRUE(decode(PANIC));
    const char *s = serialize(EMBED_SIZEOF(g_json));
    TEST_ASSERT_EQUAL_STRING("{\"core\":0,\"cause\":\"IllegalInstruction\",\"pc\":\"0x400e14ed\","
                             "\"excvaddr\":\"0x00000000\","
                             "\"backtrace\":[\"0x400e14ed\",\"0x400d0802\"]}",
                             s);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX), ExcV.n);
}

// A dump with no register section still names the fault address. The outermost backtrace frame is the PC of the
// panic, and the guide prints it as the first pair.
void test_pc_falls_back_to_the_first_frame(void)
{
    TEST_ASSERT_TRUE(decode("Backtrace: 0x400e1111:0x3ffc0000 0x400e2222:0x3ffc0020 |<-CORRUPTED\n"));
    TEST_ASSERT_EQUAL_INT(-1, g_info.core);
    TEST_ASSERT_EQUAL_STRING("", g_info.cause);
    TEST_ASSERT_FALSE(g_info.has_excvaddr);
    TEST_ASSERT_EQUAL_size_t(2u, g_info.frame_count);
    TEST_ASSERT_EQUAL_HEX32(0x400e1111u, g_info.pc);
}

// The report does not make up a field that is not in the dump. With no core number and no fault data address,
// neither member appears.
void test_absent_fields_are_omitted_from_the_report(void)
{
    TEST_ASSERT_TRUE(decode("Backtrace: 0x400e1111:0x3ffc0000\n"));
    const char *s = serialize(EMBED_SIZEOF(g_json));
    TEST_ASSERT_EQUAL_STRING("{\"cause\":\"\",\"pc\":\"0x400e1111\",\"backtrace\":[\"0x400e1111\"]}", s);
}

// A dual-core part names the core that faulted, and the decimal emitter carries more than one digit.
void test_core_number_is_decimal(void)
{
    TEST_ASSERT_TRUE(decode("Guru Meditation Error: Core 1 panic'ed (LoadProhibited).\n"));
    TEST_ASSERT_EQUAL_INT(1, g_info.core);
    TEST_ASSERT_EQUAL_STRING("{\"core\":1,\"cause\":\"LoadProhibited\",\"pc\":\"0x00000000\",\"backtrace\":[]}",
                             serialize(EMBED_SIZEOF(g_json)));

    TEST_ASSERT_TRUE(decode("Guru Meditation Error: Core 12 panic'ed (LoadProhibited).\n"));
    TEST_ASSERT_EQUAL_INT(12, g_info.core);
}

// The register values are C hex literals. Thus the decoder reads the two forms of the marker. A run stops at the
// first character that is not a hex digit, and the value ends at 32 bits.
void test_hex_literals(void)
{
    TEST_ASSERT_TRUE(decode("PC      : 0X400dbeef\n")); // capital marker
    TEST_ASSERT_EQUAL_HEX32(0x400dbeefu, g_info.pc);

    TEST_ASSERT_TRUE(decode("PC      : 0x1z\n")); // 'z' is not a hex digit
    TEST_ASSERT_EQUAL_HEX32(0x1u, g_info.pc);

    TEST_ASSERT_TRUE(decode("PC      : 0x123456789\n")); // a ninth nibble is past 32 bits
    TEST_ASSERT_EQUAL_HEX32(0x12345678u, g_info.pc);

    TEST_ASSERT_FALSE(decode("PC      : 0x\n"));    // the marker with no digits is not a literal
    TEST_ASSERT_FALSE(decode("PC      : 01234\n")); // digits with no marker
    TEST_ASSERT_FALSE(decode("PC      : zz\n"));
    TEST_ASSERT_FALSE(decode("PC 400d1234\n")); // no colon. Thus no value to read
    TEST_ASSERT_EQUAL_HEX32(0u, g_info.pc);
}

// A backtrace entry is a pc and its stack pointer, with ':' between them. Each other text ends the list, and the
// decoder does not read it as a frame.
void test_a_frame_is_a_pc_colon_sp_pair(void)
{
    TEST_ASSERT_FALSE(decode("Backtrace: 0x400d1234 0x3ffb2200\n")); // a space where the ':' belongs
    TEST_ASSERT_EQUAL_size_t(0u, g_info.frame_count);

    TEST_ASSERT_TRUE(decode("Core 0 panic'ed (BadSP). Backtrace: 0x400d1000:0xZZ\n"));
    TEST_ASSERT_EQUAL_size_t(0u, g_info.frame_count);

    // the guide's corruption marker is not a pair. Thus the frames ahead of it are kept and it is not
    TEST_ASSERT_TRUE(decode("Backtrace: 0x400d1000:0x3ffb0000 |<-CORRUPTED\n"));
    TEST_ASSERT_EQUAL_size_t(1u, g_info.frame_count);
}

// Append " 0x400dXXXX:0x3ffbXXXX" for frame @p i. Thus a case can go past the cap without stdio.
static embed_word put_frame(char *dst, embed_word at, unsigned i)
{
    static const char HEX[] = "0123456789abcdef";
    const char *lead = " 0x400d";
    for (embed_word k = 0; lead[k]; k++)
    {
        dst[at++] = lead[k];
    }
    dst[at++] = HEX[(i >> 12) & 0xF];
    dst[at++] = HEX[(i >> 8) & 0xF];
    dst[at++] = HEX[(i >> 4) & 0xF];
    dst[at++] = HEX[i & 0xF];
    const char *mid = ":0x3ffb";
    for (embed_word k = 0; mid[k]; k++)
    {
        dst[at++] = mid[k];
    }
    dst[at++] = HEX[(i >> 12) & 0xF];
    dst[at++] = HEX[(i >> 8) & 0xF];
    dst[at++] = HEX[(i >> 4) & 0xF];
    dst[at++] = HEX[i & 0xF];
    dst[at] = '\0';
    return at;
}

// A backtrace longer than the retained depth stops at that depth instead of writing past the array.
void test_the_frame_list_stops_at_its_capacity(void)
{
    char text[2048];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (text), .src = ("Backtrace:"), .bytes = (11));
    embed_word at = 10;
    for (unsigned i = 0; i < PROTOCORE_EXC_MAX_FRAMES + 3u; i++)
    {
        at = put_frame(text, at, i);
    }
    TEST_ASSERT_TRUE(decode(text));
    TEST_ASSERT_EQUAL_size_t((embed_word)PROTOCORE_EXC_MAX_FRAMES, g_info.frame_count);
    TEST_ASSERT_EQUAL_HEX32(0x400d0000u, g_info.frames[0].pc);
    TEST_ASSERT_EQUAL_HEX32(0x400d0000u + PROTOCORE_EXC_MAX_FRAMES - 1u,
                            g_info.frames[PROTOCORE_EXC_MAX_FRAMES - 1].pc);
}

// The decoder copies the cause into a fixed field. Thus it cuts and terminates a long cause. A cause whose
// closing parenthesis never arrives stops at the end of the text.
void test_the_cause_is_bounded(void)
{
    TEST_ASSERT_TRUE(decode("panic'ed (ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789).\n"));
    TEST_ASSERT_EQUAL_size_t(EMBED_SIZEOF(g_info.cause) - 1u,
                             EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (g_info.cause), .cap = MMGR_CARCER_MAX));
    TEST_ASSERT_EQUAL_STRING("ABCDEFGHIJKLMNOPQRSTUVWXYZ01234", g_info.cause);

    TEST_ASSERT_TRUE(decode("Core 0 panic'ed (Trunc"));
    TEST_ASSERT_EQUAL_STRING("Trunc", g_info.cause);
}

// RFC 8259 sec 7: a string MUST escape the quotation mark and the reverse solidus.
void test_json_escapes_the_two_characters_a_string_must(void)
{
    TEST_ASSERT_TRUE(decode("Guru Meditation Error: Core 0 panic'ed (a\"b\\c).\n"
                            "Backtrace: 0x400d1234:0x3ffb0000\n"));
    TEST_ASSERT_EQUAL_STRING("a\"b\\c", g_info.cause);
    TEST_ASSERT_EQUAL_STRING("{\"core\":0,\"cause\":\"a\\\"b\\\\c\",\"pc\":\"0x400d1234\","
                             "\"backtrace\":[\"0x400d1234\"]}",
                             serialize(EMBED_SIZEOF(g_json)));
}

// Text with none of the three markers is not a panic dump, and an empty text is not a panic dump.
void test_text_that_is_not_a_dump_is_reported_as_such(void)
{
    TEST_ASSERT_FALSE(decode("nothing to see here\n"));
    TEST_ASSERT_FALSE(decode(""));
}

// The decoder writes no part of a report that does not fit. The panel cannot read a cut JSON object, and a partial
// backtrace names the wrong frames.
void test_json_fails_closed_on_a_short_buffer(void)
{
    TEST_ASSERT_TRUE(decode(PANIC));
    (void)serialize(8);
    TEST_ASSERT_EQUAL_size_t(0u, ExcV.n);
    TEST_ASSERT_EQUAL_CHAR('\0', g_json[0]);
}

void test_null_arguments_are_refused(void)
{
    ExcV.parse_args.text = EMBED_NULL;
    ExcV.parse_args.info = &g_info;
    Exc.parse(exc_decoder_work);
    TEST_ASSERT_FALSE(ExcV.ok);

    ExcV.parse_args.text = "Backtrace: 0x400d1000:0x3ffb0000\n";
    ExcV.parse_args.info = EMBED_NULL;
    Exc.parse(exc_decoder_work);
    TEST_ASSERT_FALSE(ExcV.ok);

    ExcV.parse_args.info = EMBED_NULL;
    ExcV.out_args.out = g_json;
    ExcV.out_args.cap = EMBED_SIZEOF(g_json);
    Exc.json(exc_decoder_work);
    TEST_ASSERT_EQUAL_size_t(0u, ExcV.n);

    ExcV.parse_args.info = &g_info;
    ExcV.out_args.out = EMBED_NULL;
    ExcV.out_args.cap = EMBED_SIZEOF(g_json);
    Exc.json(exc_decoder_work);
    TEST_ASSERT_EQUAL_size_t(0u, ExcV.n);

    ExcV.out_args.out = g_json;
    ExcV.out_args.cap = 0;
    Exc.json(exc_decoder_work);
    TEST_ASSERT_EQUAL_size_t(0u, ExcV.n);
}

// ---- the stored crash image (exc_coredump.c) --------------------------------
//
// The host platform holds the image, its summary and its frames. The cases below set them, and read them back through
// the five entries of the image. The image is three chunks long. Thus a save streams it in three writes.

#define IMAGE_LEN (2u * PROTOCORE_EXC_COREDUMP_CHUNK + 100u)

static embed_u8 g_image[IMAGE_LEN];
static embed_u8 g_read[IMAGE_LEN];

// The file backend of a save: one file, its bytes in g_file, a count of the writes, and the write that fails.
static embed_u8 g_file[IMAGE_LEN];
static embed_word g_file_len;
static int g_file_writes;
static int g_file_fail_write; // 0 is none, n fails the nth write
static int g_file_open_fails;
static int g_file_closed;
static int g_file_removed;

static int file_open(const char *path, int mode)
{
    (void)path;
    TEST_ASSERT_EQUAL_INT(PROTOCORE_MNT_WRITE, mode);
    if (g_file_open_fails)
    {
        return -1;
    }
    g_file_len = 0;
    return 3;
}

static int file_write(int handle, const void *buf, embed_word n)
{
    TEST_ASSERT_EQUAL_INT(3, handle);
    g_file_writes++;
    if (g_file_writes == g_file_fail_write)
    {
        return (int)(n / 2u);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_file + g_file_len, .src = buf, .bytes = n);
    g_file_len += n;
    return (int)n;
}

static int g_file_fail_close;
static embed_bool file_close(int handle)
{
    TEST_ASSERT_EQUAL_INT(3, handle);
    g_file_closed++;
    return (embed_bool)(g_file_fail_close == 0);
}

static embed_bool file_remove(const char *path)
{
    (void)path;
    g_file_removed++;
    return EMBED_TRUE;
}

static const protocore_mnt_backend g_file_sys = {
    .open = file_open,
    .write = file_write,
    .close = file_close,
    .remove = file_remove,
};

// Stores an image of IMAGE_LEN bytes, each byte its offset modulo 251, and a summary with three frames.
static void store_crash(void)
{
    static const embed_u32 frames[3] = {0x400d1000u, 0x400d2000u, 0x400d3000u};
    for (embed_word i = 0; i < IMAGE_LEN; i++)
    {
        g_image[i] = (embed_u8)(i % 251u);
    }
    protocore_host_set_crashdump(g_image, IMAGE_LEN);
    protocore_host_set_crash_summary(0x400e14edu, 0x3ffb5030u, "loopTask");
    protocore_host_set_crash_frames(frames, 3u);
    g_file_len = 0;
    g_file_writes = 0;
    g_file_fail_write = 0;
    g_file_open_fails = 0;
    g_file_closed = 0;
    g_file_removed = 0;
    g_file_fail_close = 0;
}

// Saves the image to "/crash.bin" through g_file_sys. Gives the outcome.
static embed_bool save(const protocore_mnt_backend *file_sys, const char *path)
{
    ExcV.dump.file_sys = file_sys;
    ExcV.dump.path = path;
    Exc.save(exc_decoder_work);
    return ExcV.ok;
}

// An image that is there gives its size. With no image, the entry reports none.
void test_present_reports_the_size_of_a_stored_image(void)
{
    ExcCoreDump img = {0};
    store_crash();
    ExcV.dump.img = &img;
    Exc.present(exc_decoder_work);
    TEST_ASSERT_TRUE(ExcV.ok);
    TEST_ASSERT_EQUAL_size_t(IMAGE_LEN, img.size);
    TEST_ASSERT_EQUAL_UINT32(0u, img.addr);
    ExcV.dump.img = EMBED_NULL;
    Exc.present(exc_decoder_work);
    TEST_ASSERT_TRUE(ExcV.ok);

    Exc.erase(exc_decoder_work);
    TEST_ASSERT_TRUE(ExcV.ok);
    ExcV.dump.img = &img;
    Exc.present(exc_decoder_work);
    TEST_ASSERT_FALSE(ExcV.ok);
}

// The summary gives the PC, the fault address, the task in the cause field, and the frames. It names no core.
void test_summary_decodes_the_stored_summary(void)
{
    store_crash();
    ExcV.parse_args.info = &g_info;
    Exc.summary(exc_decoder_work);
    TEST_ASSERT_TRUE(ExcV.ok);
    TEST_ASSERT_EQUAL_INT(-1, g_info.core);
    TEST_ASSERT_EQUAL_HEX32(0x400e14edu, g_info.pc);
    TEST_ASSERT_EQUAL_HEX32(0x3ffb5030u, g_info.excvaddr);
    TEST_ASSERT_TRUE(g_info.has_excvaddr);
    TEST_ASSERT_EQUAL_STRING("loopTask", g_info.cause);
    TEST_ASSERT_EQUAL_size_t(3u, g_info.frame_count);
    TEST_ASSERT_EQUAL_HEX32(0x400d2000u, g_info.frames[1].pc);
    TEST_ASSERT_EQUAL_HEX32(0u, g_info.frames[1].sp);

    ExcV.parse_args.info = EMBED_NULL;
    Exc.summary(exc_decoder_work);
    TEST_ASSERT_FALSE(ExcV.ok);

    Exc.erase(exc_decoder_work);
    ExcV.parse_args.info = &g_info;
    Exc.summary(exc_decoder_work);
    TEST_ASSERT_FALSE(ExcV.ok);
}

// A read gives the bytes of a range of the image. The call stops a range past the end and a null buffer. An empty read
// passes and reads nothing.
void test_read_gives_a_range_of_the_image(void)
{
    store_crash();
    ExcV.dump.offset = 100u;
    ExcV.dump.buf = g_read;
    ExcV.dump.len = 200u;
    Exc.read(exc_decoder_work);
    TEST_ASSERT_TRUE(ExcV.ok);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_image + 100u, g_read, 200u);

    ExcV.dump.offset = IMAGE_LEN - 10u;
    ExcV.dump.len = 11u;
    Exc.read(exc_decoder_work);
    TEST_ASSERT_FALSE(ExcV.ok);

    ExcV.dump.len = 0u;
    Exc.read(exc_decoder_work);
    TEST_ASSERT_TRUE(ExcV.ok);

    ExcV.dump.buf = EMBED_NULL;
    ExcV.dump.len = 10u;
    Exc.read(exc_decoder_work);
    TEST_ASSERT_FALSE(ExcV.ok);
}

// A save streams the image to the file in chunks of PROTOCORE_EXC_COREDUMP_CHUNK bytes, and the file holds each byte.
void test_save_streams_the_image_in_chunks(void)
{
    store_crash();
    TEST_ASSERT_TRUE(save(&g_file_sys, "/crash.bin"));
    TEST_ASSERT_EQUAL_INT(3, g_file_writes);
    TEST_ASSERT_EQUAL_size_t(IMAGE_LEN, g_file_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_image, g_file, IMAGE_LEN);
    TEST_ASSERT_EQUAL_INT(1, g_file_closed);
    TEST_ASSERT_EQUAL_INT(0, g_file_removed);
}

// A short write closes the file and removes it. Thus no half-written image looks complete.
void test_a_short_write_removes_the_file(void)
{
    store_crash();
    g_file_fail_write = 2;
    TEST_ASSERT_FALSE(save(&g_file_sys, "/crash.bin"));
    TEST_ASSERT_EQUAL_INT(2, g_file_writes);
    TEST_ASSERT_EQUAL_INT(1, g_file_closed);
    TEST_ASSERT_EQUAL_INT(1, g_file_removed);
}

// The close can lose the last octets. The file goes then also.
void test_a_close_that_fails_removes_the_file(void)
{
    store_crash();
    g_file_fail_close = 1;
    TEST_ASSERT_FALSE(save(&g_file_sys, "/crash.bin"));
    TEST_ASSERT_EQUAL_INT(1, g_file_closed);
    TEST_ASSERT_EQUAL_INT(1, g_file_removed);
}

// A save refuses with no file system, no path, an empty path, no image, or a file that does not open.
void test_save_refuses_what_it_cannot_write(void)
{
    store_crash();
    TEST_ASSERT_FALSE(save(EMBED_NULL, "/crash.bin"));
    TEST_ASSERT_FALSE(save(&g_file_sys, EMBED_NULL));
    TEST_ASSERT_FALSE(save(&g_file_sys, ""));
    g_file_open_fails = 1;
    TEST_ASSERT_FALSE(save(&g_file_sys, "/crash.bin"));
    TEST_ASSERT_EQUAL_INT(0, g_file_writes);
    g_file_open_fails = 0;
    Exc.erase(exc_decoder_work);
    TEST_ASSERT_FALSE(save(&g_file_sys, "/crash.bin"));
    TEST_ASSERT_EQUAL_INT(0, g_file_writes);
}
