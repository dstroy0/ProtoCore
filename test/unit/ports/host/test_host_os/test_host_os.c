// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The calls of a host program that read its environment and its files (ports/host/host_os.h).

#include "cellularum_laboro/cellularum_laboro.h"
#include "ports/host/host_os.h"
#include "shared/octets/octets.h"

#include <unity.h>

// Each text has its terminator, and the last one is that of the string itself.
static const char BLOCK[] = "ABC=1\0ABCDEF=two\0EMPTY=\0NOTHING";
static char out[8192];

void setUp(void)
{
    out[0] = '\0';
}
void tearDown(void)
{
}

static embed_bool find(const char *name, embed_word cap)
{
    return protocore_platform_env_find(BLOCK, EMBED_SIZEOF(BLOCK), name, out, cap);
}

// A name is the whole text in front of the first equals sign.
void test_a_variable_has_its_whole_name(void)
{
    TEST_ASSERT_TRUE(find("ABC", EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("1", out);
    TEST_ASSERT_TRUE(find("ABCDEF", EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("two", out);
    TEST_ASSERT_TRUE(find("EMPTY", EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_STRING("", out);
    TEST_ASSERT_FALSE(find("AB", EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(find("NOTHING", EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(find("ABCDEFGH", EMBED_SIZEOF(out)));
}

// The room for the value does not cut the name. ABC is not ABCDEX, and its value fits 3 octets.
void test_a_small_buffer_does_not_shorten_the_name(void)
{
    TEST_ASSERT_FALSE(find("ABCDEX", 3u));
    TEST_ASSERT_FALSE(find("ABCDEF", 3u)); // the value has 3 octets, and its terminator has no room
    TEST_ASSERT_TRUE(find("ABCDEF", 4u));
    TEST_ASSERT_EQUAL_STRING("two", out);
}

// The program has a PATH from the shell that started it, except on macOS, where this call gives nothing.
void test_the_environment_of_the_program(void)
{
    TEST_ASSERT_FALSE(protocore_platform_env_get(EMBED_NULL, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(protocore_platform_env_get("PATH", EMBED_NULL, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(protocore_platform_env_get("PATH", out, 0u));
    TEST_ASSERT_FALSE(protocore_platform_env_get("PROTOCORE_NO_SUCH_VARIABLE", out, EMBED_SIZEOF(out)));
#if !defined(__APPLE__)
    TEST_ASSERT_TRUE(protocore_platform_env_get("PATH", out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(protocore_platform_env_get("PATH", out, 2u));
#endif
}

// Each console stream takes its octets. The kernel refuses octets at an address that no program has.
void test_the_console_of_the_program(void)
{
    const void *const nowhere = (const void *)~(embed_word)0xFFFu;
    TEST_ASSERT_EQUAL_INT(1, protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, "\n", 1u));
    TEST_ASSERT_EQUAL_INT(1, protocore_platform_console_write(PROTOCORE_CONSOLE_ERR, "\n", 1u));
    TEST_ASSERT_EQUAL_INT(-1, protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, nowhere, 1u));
}

// A file that a program writes has its octets and its size, and a read starts at the place of the last seek.
void test_a_file_of_the_program(void)
{
    static const char TEXT[] = "0123456789";
    static const char NAME[] = "test_host_os.txt";
    TEST_ASSERT_TRUE(protocore_platform_file_open("no/such/directory/file", PROTOCORE_FILE_READ) == -1);
    TEST_ASSERT_TRUE(protocore_platform_file_open("no/such/directory/file", PROTOCORE_FILE_WRITE) == -1);
    TEST_ASSERT_TRUE(protocore_platform_file_open("no/such/directory/file", PROTOCORE_FILE_UPDATE) == -1);
    const embed_i64 made = protocore_platform_file_open(NAME, PROTOCORE_FILE_WRITE);
    TEST_ASSERT_TRUE(made != -1);
    TEST_ASSERT_EQUAL_INT32(10, protocore_platform_file_write(made, TEXT, 10u));
    protocore_platform_file_close(made);
    const embed_i64 file = protocore_platform_file_open(NAME, PROTOCORE_FILE_READ);
    TEST_ASSERT_TRUE(file != -1);
    TEST_ASSERT_TRUE(protocore_platform_file_size(file) == 10);
    TEST_ASSERT_TRUE(protocore_platform_file_seek(file, 7u));
    TEST_ASSERT_EQUAL_INT32(3, protocore_platform_file_read(file, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_MEMORY("789", out, 3u);
    TEST_ASSERT_EQUAL_INT32(0, protocore_platform_file_read(file, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT32(-1, protocore_platform_file_write(file, TEXT, 1u)); // the open was for reads
    protocore_platform_file_close(file);
    TEST_ASSERT_EQUAL_INT32(-1, protocore_platform_file_read(file, out, 1u));
}
