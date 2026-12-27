// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for schema-driven config export / restore (server/storage/config_io/config_io.h).
//
// The blob format is this module's own, not a standard's. Thus every expectation here is category 3:
// a property the pair must hold in each implementation. The main one is
// test_export_import_round_trip - the whole point of the blob is to carry a device's settings to
// another device and back. Thus export followed by import into a wiped store must reproduce every
// field's value exactly. A formatter and a parser that disagree lose settings silently on restore.
//
// The key and value length limits come from the store this writes into: config_store.h states
// "Keys are limited to 15 chars (NVS), plus null".

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "server/storage/config_io/config_io.h"
#include "server/storage/config_store/config_store.h"

#include <unity.h>

static embed_u8 config_io_work[16]; // the borrow an entry takes; ConfigIo never reads it

static const protocore_cfg_field SCHEMA[] = {
    {"ssid", PROTOCORE_CFG_STR},
    {"port", PROTOCORE_CFG_U32},
    {"name", PROTOCORE_CFG_STR},
};
static const embed_word N = EMBED_SIZEOF(SCHEMA) / EMBED_SIZEOF(SCHEMA[0]);

void setUp(void)
{
    ConfigStoreV.begin_args.ns = "t";
    ConfigStore.begin(protocore_config_store_span());
    ConfigStore.clear(protocore_config_store_span());
}
void tearDown(void)
{
}

static const char *get_str(const char *key)
{
    static char buf[64];
    ConfigStoreV.get_str_args.key = key;
    ConfigStoreV.get_str_args.out = buf;
    ConfigStoreV.get_str_args.out_cap = EMBED_SIZEOF(buf);
    ConfigStoreV.get_str_args.def = "";
    ConfigStore.get_str(protocore_config_store_span());
    return buf;
}

// One field per line, "key=value", in schema order. Each line ends with a newline, and the last line
// too. The return is the character count. Thus it agrees with the text's own length.
void test_export_writes_one_key_value_line_per_field(void)
{
    ConfigStoreV.set_str_args.key = "ssid";
    ConfigStoreV.set_str_args.val = "myssid";
    ConfigStore.set_str(protocore_config_store_span());
    ConfigStoreV.set_u32_args.key = "port";
    ConfigStoreV.set_u32_args.val = 8080;
    ConfigStore.set_u32(protocore_config_store_span());
    ConfigStoreV.set_str_args.key = "name";
    ConfigStoreV.set_str_args.val = "node1";
    ConfigStore.set_str(protocore_config_store_span());

    char buf[256];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = buf;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(buf);
    ConfigIo.export_lines(config_io_work);
    int n = ConfigIoV.n;
    TEST_ASSERT_EQUAL_STRING("ssid=myssid\nport=8080\nname=node1\n", buf);
    TEST_ASSERT_EQUAL_INT((int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), n);
}

// The export writes a field that the store does not hold at the zero of its type: the empty string,
// and the decimal 0. The export still emits the line. Thus the blob always carries the whole schema.
void test_export_carries_every_field_even_when_unset(void)
{
    char buf[256];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = buf;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(buf);
    ConfigIo.export_lines(config_io_work);
    int n = ConfigIoV.n;
    TEST_ASSERT_EQUAL_STRING("ssid=\nport=0\nname=\n", buf);
    TEST_ASSERT_EQUAL_INT((int)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), n);
}

// Export then wipe then import must restore each field to the value it had. This is the purpose of the
// blob. Thus the case covers both types and values that are awkward to parse. These are the 32-bit
// maximum, and a string that holds the '=' of the format.
void test_export_import_round_trip(void)
{
    ConfigStoreV.set_str_args.key = "ssid";
    ConfigStoreV.set_str_args.val = "abc";
    ConfigStore.set_str(protocore_config_store_span());
    ConfigStoreV.set_u32_args.key = "port";
    ConfigStoreV.set_u32_args.val = 4294967295u;
    ConfigStore.set_u32(protocore_config_store_span());
    ConfigStoreV.set_str_args.key = "name";
    ConfigStoreV.set_str_args.val = "a=b";
    ConfigStore.set_str(protocore_config_store_span());

    char blob[256];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = blob;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(blob);
    ConfigIo.export_lines(config_io_work);
    int n = ConfigIoV.n;
    TEST_ASSERT_TRUE(n > 0);

    ConfigStore.clear(protocore_config_store_span());
    ConfigStoreV.get_u32_args.key = "port";
    ConfigStoreV.get_u32_args.def = 0;
    ConfigStore.get_u32(protocore_config_store_span());
    TEST_ASSERT_EQUAL_UINT32(0u, ConfigStoreV.ms);
    TEST_ASSERT_EQUAL_STRING("", get_str("ssid"));

    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = SCHEMA;
    ConfigIoV.import_args.n = N;
    ConfigIoV.import_args.text = blob;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (blob), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(3, ConfigIoV.n);
    TEST_ASSERT_EQUAL_STRING("abc", get_str("ssid"));
    ConfigStoreV.get_u32_args.key = "port";
    ConfigStoreV.get_u32_args.def = 0;
    ConfigStore.get_u32(protocore_config_store_span());
    TEST_ASSERT_EQUAL_UINT32(4294967295u, ConfigStoreV.ms);
    TEST_ASSERT_EQUAL_STRING("a=b", get_str("name"));
}

// An import of a blob that the store already holds changes nothing. Thus a restore is safe to repeat and the
// second export is byte-identical to the first.
void test_import_is_idempotent(void)
{
    ConfigStoreV.set_str_args.key = "ssid";
    ConfigStoreV.set_str_args.val = "abc";
    ConfigStore.set_str(protocore_config_store_span());
    ConfigStoreV.set_u32_args.key = "port";
    ConfigStoreV.set_u32_args.val = 1234;
    ConfigStore.set_u32(protocore_config_store_span());
    ConfigStoreV.set_str_args.key = "name";
    ConfigStoreV.set_str_args.val = "x";
    ConfigStore.set_str(protocore_config_store_span());

    char first[256];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = first;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(first);
    ConfigIo.export_lines(config_io_work);
    (void)ConfigIoV.n;

    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = SCHEMA;
    ConfigIoV.import_args.n = N;
    ConfigIoV.import_args.text = first;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (first), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(3, ConfigIoV.n);
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = SCHEMA;
    ConfigIoV.import_args.n = N;
    ConfigIoV.import_args.text = first;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (first), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(3, ConfigIoV.n);

    char second[256];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = second;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(second);
    ConfigIo.export_lines(config_io_work);
    (void)ConfigIoV.n;
    TEST_ASSERT_EQUAL_STRING(first, second);
}

// The schema is the whitelist: the import skips a line whose key is not in it, and writes nothing. Thus a
// blob from another device cannot introduce keys this build does not declare. The count reports
// only the fields actually written.
void test_import_writes_only_keys_the_schema_declares(void)
{
    const char *text = "port=42\nbogus=99\nssid=here\n";
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = SCHEMA;
    ConfigIoV.import_args.n = N;
    ConfigIoV.import_args.text = text;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(2, ConfigIoV.n);
    ConfigStoreV.get_u32_args.key = "port";
    ConfigStoreV.get_u32_args.def = 0;
    ConfigStore.get_u32(protocore_config_store_span());
    TEST_ASSERT_EQUAL_UINT32(42u, ConfigStoreV.ms);
    TEST_ASSERT_EQUAL_STRING("here", get_str("ssid"));
    ConfigStoreV.get_u32_args.key = "bogus";
    ConfigStoreV.get_u32_args.def = 7;
    ConfigStore.get_u32(protocore_config_store_span());
    TEST_ASSERT_EQUAL_UINT32(7u, ConfigStoreV.ms);
}

// The import skips a schema entry with no key, and does not dereference it. Thus the entries after it
// are still reachable.
void test_import_steps_over_a_keyless_schema_entry(void)
{
    static const protocore_cfg_field gapped[] = {
        {EMBED_NULL, PROTOCORE_CFG_U32},
        {"zz", PROTOCORE_CFG_U32},
    };
    const char *text = "zz=7\n";
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = gapped;
    ConfigIoV.import_args.n = 2;
    ConfigIoV.import_args.text = text;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(1, ConfigIoV.n);
    ConfigStoreV.get_u32_args.key = "zz";
    ConfigStoreV.get_u32_args.def = 0;
    ConfigStore.get_u32(protocore_config_store_span());
    TEST_ASSERT_EQUAL_UINT32(7u, ConfigStoreV.ms);
}

// A field that is neither a string nor a u32 has no setter. Thus the import rejects it and does not
// guess.
void test_import_rejects_a_field_of_an_unknown_type(void)
{
    static const protocore_cfg_field bad[] = {
        {"weird", (protocore_cfg_type)9},
    };
    const char *text = "weird=5\n";
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = bad;
    ConfigIoV.import_args.n = 1;
    ConfigIoV.import_args.text = text;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
}

// A line with no '=' carries no value. Thus the import skips it and still reads the lines around it. The
// last line needs no newline at its end: the end of the text ends it.
void test_import_skips_a_line_with_no_separator(void)
{
    const char *text = "bogus\n\nport=42";
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = SCHEMA;
    ConfigIoV.import_args.n = N;
    ConfigIoV.import_args.text = text;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(1, ConfigIoV.n);
    ConfigStoreV.get_u32_args.key = "port";
    ConfigStoreV.get_u32_args.def = 0;
    ConfigStore.get_u32(protocore_config_store_span());
    TEST_ASSERT_EQUAL_UINT32(42u, ConfigStoreV.ms);
}

// The line splits on the FIRST '='. Thus everything after it is the value, separators and all.
void test_import_splits_on_the_first_separator(void)
{
    const char *text = "name=a=b=c\n";
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = SCHEMA;
    ConfigIoV.import_args.n = N;
    ConfigIoV.import_args.text = text;
    ConfigIoV.import_args.len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (text), .cap = MMGR_CARCER_MAX);
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(1, ConfigIoV.n);
    TEST_ASSERT_EQUAL_STRING("a=b=c", get_str("name"));
}

// The key limit of the store is 15 characters plus the null. Thus the store cannot hold a 16-character
// key. The import drops the line, and does not cut it into a different key. An empty key is no key at
// all. The import drops an over-long value and does not clip it.
void test_import_drops_a_line_past_the_store_limits(void)
{
    char text[512];
    embed_word pos = 0;

    const char *empty_key = "=novalue\n";
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (text + pos), .src = (empty_key),
               .bytes = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (empty_key), .cap = MMGR_CARCER_MAX)));
    pos += EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (empty_key), .cap = MMGR_CARCER_MAX);

    const char *long_key = "0123456789abcdef=5\n"; // 16 characters before the '='
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (text + pos), .src = (long_key),
               .bytes = (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (long_key), .cap = MMGR_CARCER_MAX)));
    pos += EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (long_key), .cap = MMGR_CARCER_MAX);

    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (text + pos), .src = ("ssid="), .bytes = (5));
    pos += 5;
    for (embed_word i = 0; i < 128; i++) // 128 characters, one past the 127 a value may carry
    {
        text[pos++] = 'x';
    }
    text[pos++] = '\n';
    text[pos] = '\0';

    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = SCHEMA;
    ConfigIoV.import_args.n = N;
    ConfigIoV.import_args.text = text;
    ConfigIoV.import_args.len = pos;
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    TEST_ASSERT_EQUAL_STRING("", get_str("ssid"));
}

// A buffer too small for the whole schema reports 0 and leaves an empty string. It does not leave a
// blob with some of the fields. A restore of a partial export drops the rest with no warning.
void test_export_fails_closed_on_a_short_buffer(void)
{
    ConfigStoreV.set_str_args.key = "ssid";
    ConfigStoreV.set_str_args.val = "value";
    ConfigStore.set_str(protocore_config_store_span());

    char buf[4];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = buf;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(buf);
    ConfigIo.export_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    TEST_ASSERT_EQUAL_STRING("", buf);

    // One byte short of the whole blob is still a refusal, and the export writes no partial blob.
    char whole[64];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = whole;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(whole);
    ConfigIo.export_lines(config_io_work);
    int n = ConfigIoV.n;
    TEST_ASSERT_TRUE(n > 0);
    char tight[64];
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = tight;
    ConfigIoV.export_args.cap = (embed_word)n;
    ConfigIo.export_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    TEST_ASSERT_EQUAL_STRING("", tight);
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = SCHEMA;
    ConfigIoV.export_args.n = N;
    ConfigIoV.export_args.out = tight;
    ConfigIoV.export_args.cap = (embed_word)n + 1;
    ConfigIo.export_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(n, ConfigIoV.n);
}

// A call with no destination, no schema, or no text writes nothing and reports nothing written. The
// call refuses a zero capacity before it writes the buffer.
void test_missing_arguments_are_refused(void)
{
    char out[128];
    static const protocore_cfg_field one[] = {{"ssid", PROTOCORE_CFG_STR}};

    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = one;
    ConfigIoV.export_args.n = 1;
    ConfigIoV.export_args.out = EMBED_NULL;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(out);
    ConfigIo.export_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = EMBED_NULL;
    ConfigIoV.export_args.n = 1;
    ConfigIoV.export_args.out = out;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(out);
    ConfigIo.export_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = EMBED_NULL;
    ConfigIoV.import_args.n = 1;
    ConfigIoV.import_args.text = "ssid=x";
    ConfigIoV.import_args.len = 6;
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    ConfigIoV.import_args.ns = "t";
    ConfigIoV.import_args.fields = one;
    ConfigIoV.import_args.n = 1;
    ConfigIoV.import_args.text = EMBED_NULL;
    ConfigIoV.import_args.len = 0;
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);

    char sentinel[8] = {'z', '\0'};
    ConfigIoV.export_args.ns = "t";
    ConfigIoV.export_args.fields = one;
    ConfigIoV.export_args.n = 1;
    ConfigIoV.export_args.out = sentinel;
    ConfigIoV.export_args.cap = 0;
    ConfigIo.export_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    TEST_ASSERT_EQUAL_CHAR('z', sentinel[0]);

    // The store refuses an empty namespace. Thus each call reports nothing.
    ConfigIoV.export_args.ns = "";
    ConfigIoV.export_args.fields = one;
    ConfigIoV.export_args.n = 1;
    ConfigIoV.export_args.out = out;
    ConfigIoV.export_args.cap = EMBED_SIZEOF(out);
    ConfigIo.export_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
    ConfigIoV.import_args.ns = "";
    ConfigIoV.import_args.fields = one;
    ConfigIoV.import_args.n = 1;
    ConfigIoV.import_args.text = "ssid=x";
    ConfigIoV.import_args.len = 6;
    ConfigIo.import_lines(config_io_work);
    TEST_ASSERT_EQUAL_INT(0, ConfigIoV.n);
}
