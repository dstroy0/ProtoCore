// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the WebDAV wire core (network_drivers/application/webdav/webdav.h).
//
// RFC 4918 sec 9.10.5 prints a Lock Compatibility Table with all six outcomes. Against no lock, the server grants a
// shared and an exclusive request. Against a shared lock, it grants only a shared one. Against an exclusive lock, it
// grants neither. test_rfc4918_lock_compatibility_table walks every cell of that table. It is the main case here,
// because only the lock manager of this module can lose data if it is wrong. A granted lock that the server must refuse
// lets two writers into the same resource.
//
// The other cases use the Depth ABNF of sec 10.2, and the If-header ABNF of sec 10.4.2 with the examples of secs 10.4.6
// and 10.4.7. They also use sec 9.1 for the 207 Multi-Status document, and XML 1.0 sec 2.4 for the five predefined
// entities that the escaper writes.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/webdav/webdav.h"

#include <unity.h>

static embed_u8 webdav_work[16]; // the borrow an entry takes; Webdav never reads it

void setUp(void)
{
}
void tearDown(void)
{
}

// RFC 4918 sec 9.10.5, every cell:
//
// ```
//   Current State     Shared Lock OK   Exclusive Lock OK
//   None              True             True
//   Shared Lock       True             False
//   Exclusive Lock    False            False
// ```
void test_rfc4918_lock_compatibility_table(void)
{
    DavLockTable t;

    // Row "None".
    Webdav.lock_init(webdav_work, &t);
    const DavLock *webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-s", EMBED_FALSE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-x", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);

    // Row "Shared Lock": the server grants another shared lock, and not an exclusive one.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-s1", EMBED_FALSE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-s2", EMBED_FALSE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-x", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);

    // Row "Exclusive Lock": the server grants neither.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-x1", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-s", EMBED_FALSE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok-x2", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
}

// sec 9.10.3: a Depth-infinity lock covers the whole subtree. Thus it conflicts with a lock anywhere
// under it, while a Depth-0 lock covers only its own resource. sec 5.2 makes the boundary a path
// segment. Thus a lock on /a must not reach /ab.
void test_lock_scope_follows_depth_and_segment_boundaries(void)
{
    DavLockTable t;

    Webdav.lock_init(webdav_work, &t);
    const DavLock *webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/a", "tok-inf", EMBED_TRUE, EMBED_TRUE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/a/b", "tok2", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/a/b/c", "tok3", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/ab", "tok4", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/b", "tok5", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);

    // A Depth-0 lock reaches no further than itself.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/a", "tok0", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/a/b", "tok6", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);

    // A new Depth-infinity lock over a current lock inside its subtree also conflicts.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/a/b", "tokx", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/a", "toky", EMBED_TRUE, EMBED_TRUE, 0);
    TEST_ASSERT_NULL(webdav_ptr);

    // A Depth-infinity lock on the root covers every path below it.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/", "root", EMBED_TRUE, EMBED_TRUE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/anything/at/all", "tokz", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
}

// Sec 8.3: a collection URL with and without its final slash names the same resource. Thus a query on one must find a
// lock on the other.
void test_lock_paths_normalize_the_trailing_slash(void)
{
    DavLockTable t;
    Webdav.lock_init(webdav_work, &t);
    const DavLock *webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/dir/", "tok", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_find(webdav_work, &t, "/dir");
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_find(webdav_work, &t, "/dir/");
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/dir", "tok2", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);

    // The root keeps its single slash, and does not become empty.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/", "root", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_find(webdav_work, &t, "/");
    TEST_ASSERT_NOT_NULL(webdav_ptr);
}

// Sec 7.1: a write to a locked resource MUST fail if the request does not submit the lock token. The server denies a
// write with no token or the wrong token. The correct token lets it through. A resource with no lock always accepts a
// write.
void test_write_needs_the_covering_lock_token(void)
{
    DavLockTable t;
    Webdav.lock_init(webdav_work, &t);
    embed_bool webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/r", EMBED_NULL, EMBED_FALSE);
    TEST_ASSERT_TRUE(webdav_ok); // nothing locked yet

    const DavLock *webdav_ptr =
        Webdav.lock_acquire(webdav_work, &t, "/r", "opaquelocktoken:1", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/r", EMBED_NULL, EMBED_FALSE);
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/r", "(<opaquelocktoken:2>)", EMBED_FALSE);
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/r", "(<opaquelocktoken:1>)", EMBED_FALSE);
    TEST_ASSERT_TRUE(webdav_ok);
    webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/other", EMBED_NULL, EMBED_FALSE);
    TEST_ASSERT_TRUE(webdav_ok);

    // A Depth-infinity lock gates its whole subtree the same way.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/c", "opaquelocktoken:9", EMBED_TRUE, EMBED_TRUE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/c/deep/file", EMBED_NULL, EMBED_FALSE);
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/c/deep/file", "(<opaquelocktoken:9>)", EMBED_FALSE);
    TEST_ASSERT_TRUE(webdav_ok);

    // UNLOCK releases by token and the resource becomes writable again.
    webdav_ok = Webdav.lock_release(webdav_work, &t, "opaquelocktoken:9");
    TEST_ASSERT_TRUE(webdav_ok);
    webdav_ok = Webdav.lock_can_write(webdav_work, &t, "/c/deep/file", EMBED_NULL, EMBED_FALSE);
    TEST_ASSERT_TRUE(webdav_ok);
    webdav_ok = Webdav.lock_release(webdav_work, &t, "opaquelocktoken:9");
    TEST_ASSERT_FALSE(webdav_ok); // already gone
}

// Sec 6.6: a lock ends when its timeout expires. Sec 9.10.2 lets a LOCK refresh move the timeout later. The sweep never
// removes a lock with no timeout.
void test_lock_timeout_and_refresh(void)
{
    DavLockTable t;
    Webdav.lock_init(webdav_work, &t);
    const DavLock *webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "tok", EMBED_TRUE, EMBED_FALSE, 100);
    TEST_ASSERT_NOT_NULL(webdav_ptr);

    embed_word webdav_n = Webdav.lock_sweep(webdav_work, &t, 99);
    TEST_ASSERT_EQUAL_size_t(0, webdav_n); // not yet
    webdav_ptr = Webdav.lock_find(webdav_work, &t, "/r");
    TEST_ASSERT_NOT_NULL(webdav_ptr);

    // A refresh moves the expiry. Thus the old expiry second passes, and the lock stays.
    webdav_ptr = Webdav.lock_refresh(webdav_work, &t, "tok", 200);
    const DavLock *l = webdav_ptr;
    TEST_ASSERT_NOT_NULL(l);
    TEST_ASSERT_EQUAL_UINT32(200, l->expiry_s);
    webdav_n = Webdav.lock_sweep(webdav_work, &t, 100);
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
    webdav_ptr = Webdav.lock_find(webdav_work, &t, "/r");
    TEST_ASSERT_NOT_NULL(webdav_ptr);

    webdav_n = Webdav.lock_sweep(webdav_work, &t, 200);
    TEST_ASSERT_EQUAL_size_t(1, webdav_n); // the expiry second itself
    webdav_ptr = Webdav.lock_find(webdav_work, &t, "/r");
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_refresh(webdav_work, &t, "tok", 300);
    TEST_ASSERT_NULL(webdav_ptr); // no live lock has that token

    // Expiry 0 means no timeout.
    Webdav.lock_init(webdav_work, &t);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", "forever", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
    webdav_n = Webdav.lock_sweep(webdav_work, &t, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
    webdav_ptr = Webdav.lock_find(webdav_work, &t, "/r");
    TEST_ASSERT_NOT_NULL(webdav_ptr);
}

// The table is a fixed structural bound. When every entry holds a lock, the server refuses one more LOCK with no
// conflict, and does not overwrite a lock.
void test_lock_table_is_bounded(void)
{
    DavLockTable t;
    Webdav.lock_init(webdav_work, &t);
    char path[16];
    char token[16];
    for (int i = 0; i < PROTOCORE_DAV_LOCK_MAX; i++)
    {
        path[0] = '/';
        path[1] = (char)('a' + i);
        path[2] = '\0';
        token[0] = 't';
        token[1] = (char)('a' + i);
        token[2] = '\0';
        const DavLock *webdav_ptr = Webdav.lock_acquire(webdav_work, &t, path, token, EMBED_TRUE, EMBED_FALSE, 0);
        TEST_ASSERT_NOT_NULL(webdav_ptr);
    }
    const DavLock *webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/zz", "tzz", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);

    // A release of one lock entry makes room again.
    embed_bool webdav_ok = Webdav.lock_release(webdav_work, &t, "ta");
    TEST_ASSERT_TRUE(webdav_ok);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/zz", "tzz", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NOT_NULL(webdav_ptr);
}

// The server refuses a path or token longer than its fixed field. A lock truncated with no report guards the wrong
// resource, or answers to a token that no client holds.
void test_lock_oversized_path_and_token_are_refused(void)
{
    DavLockTable t;
    Webdav.lock_init(webdav_work, &t);

    char long_path[PROTOCORE_DAV_LOCK_PATH_MAX + 8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (long_path), .val = (embed_u8)('p'),
               .bytes = (EMBED_SIZEOF(long_path) - 1));
    long_path[0] = '/';
    long_path[EMBED_SIZEOF(long_path) - 1] = '\0';
    const DavLock *webdav_ptr = Webdav.lock_acquire(webdav_work, &t, long_path, "tok", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);

    char long_token[PROTOCORE_DAV_LOCK_TOKEN_MAX + 8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (long_token), .val = (embed_u8)('t'),
               .bytes = (EMBED_SIZEOF(long_token) - 1));
    long_token[EMBED_SIZEOF(long_token) - 1] = '\0';
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", long_token, EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);

    webdav_ptr = Webdav.lock_acquire(webdav_work, EMBED_NULL, "/r", "tok", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, EMBED_NULL, "tok", EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_acquire(webdav_work, &t, "/r", EMBED_NULL, EMBED_TRUE, EMBED_FALSE, 0);
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_find(webdav_work, EMBED_NULL, "/r");
    TEST_ASSERT_NULL(webdav_ptr);
    webdav_ptr = Webdav.lock_find(webdav_work, &t, EMBED_NULL);
    TEST_ASSERT_NULL(webdav_ptr);
    embed_bool webdav_ok = Webdav.lock_release(webdav_work, EMBED_NULL, "tok");
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.lock_release(webdav_work, &t, EMBED_NULL);
    TEST_ASSERT_FALSE(webdav_ok);
    embed_word webdav_n = Webdav.lock_sweep(webdav_work, EMBED_NULL, 1);
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
}

// RFC 4918 sec 10.4.2: State-token = Coded-URL, and a Coded-URL is "<" Simple-ref ">" inside a
// condition list. The cases use the examples of sec 10.4.6 and 10.4.7 verbatim:
//
// ```
//   (<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2> ["I am an ETag"])
//   (Not <urn:uuid:181d4fae-...> <urn:uuid:58f202ac-...>)
// ```
//
// They also use the tagged form of the Tagged-list of sec 10.4.7, where a Resource-Tag comes before
// the first list.
void test_if_header_state_token(void)
{
    char out[64];

    embed_bool webdav_ok = Webdav.if_token(
        webdav_work, "(<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2> [\"I am an ETag\"])", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2", out);

    // "Not" prefixes the condition; the first Coded-URL is still the token the list names.
    webdav_ok =
        Webdav.if_token(webdav_work, "(Not <urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2>)", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2", out);

    // Tagged-list: the Resource-Tag before the '(' is not the state token.
    webdav_ok = Webdav.if_token(webdav_work, "</resource1> (<opaquelocktoken:abc-pc>)", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("opaquelocktoken:abc-pc", out);

    // An entity-tag-only condition carries no state token.
    webdav_ok = Webdav.if_token(webdav_work, "([\"I am another ETag\"])", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    // No condition list at all.
    webdav_ok = Webdav.if_token(webdav_work, "<opaquelocktoken:abc>", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    // Unterminated Coded-URL.
    webdav_ok = Webdav.if_token(webdav_work, "(<opaquelocktoken:abc", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);

    // The parser refuses a token that does not fit, and does not truncate it.
    char tiny[8];
    webdav_ok = Webdav.if_token(webdav_work, "(<opaquelocktoken:abc>)", tiny, EMBED_SIZEOF(tiny));
    TEST_ASSERT_FALSE(webdav_ok);

    webdav_ok = Webdav.if_token(webdav_work, EMBED_NULL, out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.if_token(webdav_work, "(<a>)", EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.if_token(webdav_work, "(<a>)", out, 0);
    TEST_ASSERT_FALSE(webdav_ok);
}

// RFC 4918 sec 10.2: Depth = "Depth" ":" ("0" | "1" | "infinity"). Anything else is not a Depth
// value. Thus the caller's per-method default stands (sec 10.2 leaves the absent case to the method).
void test_depth_header(void)
{
    int webdav_i32 = Webdav.depth(webdav_work, "0", 1);
    TEST_ASSERT_EQUAL_INT(0, webdav_i32);
    webdav_i32 = Webdav.depth(webdav_work, "1", 0);
    TEST_ASSERT_EQUAL_INT(1, webdav_i32);
    webdav_i32 = Webdav.depth(webdav_work, "infinity", 0);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_DAV_DEPTH_INFINITY, webdav_i32);
    TEST_ASSERT_EQUAL_INT(0x7fffffff, PROTOCORE_DAV_DEPTH_INFINITY);

    webdav_i32 = Webdav.depth(webdav_work, EMBED_NULL, 7);
    TEST_ASSERT_EQUAL_INT(7, webdav_i32);
    webdav_i32 = Webdav.depth(webdav_work, "", 7);
    TEST_ASSERT_EQUAL_INT(7, webdav_i32);
    webdav_i32 = Webdav.depth(webdav_work, "2", 7);
    TEST_ASSERT_EQUAL_INT(7, webdav_i32);
    webdav_i32 = Webdav.depth(webdav_work, "Infinity", 7);
    TEST_ASSERT_EQUAL_INT(7, webdav_i32); // the ABNF token is lowercase
    webdav_i32 = Webdav.depth(webdav_work, "0 ", 7);
    TEST_ASSERT_EQUAL_INT(7, webdav_i32);
}

// RFC 4918 sec 9 names the methods that WebDAV adds to HTTP, and sec 9.1 through 9.11 define them. They are PROPFIND,
// PROPPATCH, MKCOL, COPY, MOVE, LOCK and UNLOCK, with the HTTP methods that a DAV server also answers. Each other token
// is not one of them.
void test_method_classification(void)
{
    struct
    {
        const char *name;
        WebDavMethod want;
    } static const CASES[] = {
        {"OPTIONS", DAV_M_OPTIONS},
        {"GET", DAV_M_GET},
        {"HEAD", DAV_M_HEAD},
        {"PUT", DAV_M_PUT},
        {"DELETE", DAV_M_DELETE},
        {"PROPFIND", DAV_M_PROPFIND},
        {"PROPPATCH", DAV_M_PROPPATCH},
        {"MKCOL", DAV_M_MKCOL},
        {"COPY", DAV_M_COPY},
        {"MOVE", DAV_M_MOVE},
        {"LOCK", DAV_M_LOCK},
        {"UNLOCK", DAV_M_UNLOCK},
        {"POST", DAV_M_UNSUPPORTED},
        {"PATCH", DAV_M_UNSUPPORTED},
        {"", DAV_M_UNSUPPORTED},
        // RFC 9110 sec 9.1 makes the method token case-sensitive. Thus a lowercase form is a different token, and not
        // one of these.
        {"propfind", DAV_M_UNSUPPORTED},
        {"Get", DAV_M_UNSUPPORTED},
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(CASES) / EMBED_SIZEOF(CASES[0]); i++)
    {
        WebDavMethod webdav_value = Webdav.method(webdav_work, CASES[i].name);
        TEST_ASSERT_EQUAL_INT_MESSAGE(CASES[i].want, webdav_value, CASES[i].name);
    }
    WebDavMethod webdav_value = Webdav.method(webdav_work, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(DAV_M_UNSUPPORTED, webdav_value);
}

// XML 1.0 sec 4.6 defines exactly five predefined entities: amp, lt, gt, apos, quot. A property value or an href with
// one of those raw characters closes the element around it. Thus the escaper replaces them, and does not change other
// characters.
void test_xml_escape(void)
{
    char out[128];

    embed_word webdav_n = Webdav.xml_escape(webdav_work, out, EMBED_SIZEOF(out), "&<>\"'");
    TEST_ASSERT_EQUAL_size_t(
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("&amp;&lt;&gt;&quot;&apos;"), .cap = MMGR_CARCER_MAX),
        webdav_n);
    TEST_ASSERT_EQUAL_STRING("&amp;&lt;&gt;&quot;&apos;", out);

    webdav_n = Webdav.xml_escape(webdav_work, out, EMBED_SIZEOF(out), "/a b/c.txt");
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ("/a b/c.txt"), .cap = MMGR_CARCER_MAX),
                             webdav_n);
    TEST_ASSERT_EQUAL_STRING("/a b/c.txt", out);

    webdav_n = Webdav.xml_escape(webdav_work, out, EMBED_SIZEOF(out), "");
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
    TEST_ASSERT_EQUAL_STRING("", out);

    // A closing tag smuggled into an href cannot survive the escape.
    Webdav.xml_escape(webdav_work, out, EMBED_SIZEOF(out), "</D:href><D:evil/>");
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("<"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = (">"), .other_cap = MMGR_CARCER_MAX)));

    // The result is always NUL-terminated inside the caller's buffer, whatever gets clipped.
    char small[8];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (small), .val = (embed_u8)(0x7F), .bytes = (EMBED_SIZEOF(small)));
    webdav_n = Webdav.xml_escape(webdav_work, small, EMBED_SIZEOF(small), "&&&&&&&&");
    embed_word n = webdav_n;
    TEST_ASSERT_TRUE(n < EMBED_SIZEOF(small));
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (small), .cap = MMGR_CARCER_MAX), n);
    webdav_n = Webdav.xml_escape(webdav_work, small, 0, "x");
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
}

// RFC 4918 sec 10.3: the Destination request header gives the URI of a destination resource. Sec 8.3 allows an absolute
// URI or an absolute path. RFC 3986 sec 2.1 makes %HH an octet. Thus the parser decodes the percent forms of the path
// before it names a file.
void test_destination_header_path(void)
{
    char out[128];

    embed_bool webdav_ok = Webdav.dest_path(webdav_work, "http://host/p/q", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("/p/q", out);
    webdav_ok = Webdav.dest_path(webdav_work, "https://host:8080/p/q", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("/p/q", out);
    webdav_ok = Webdav.dest_path(webdav_work, "/p/q", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("/p/q", out);

    // RFC 3986 sec 2.1: %20 is a space, and the hex digits are case-insensitive.
    webdav_ok = Webdav.dest_path(webdav_work, "/a%20b/c%2Fd", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("/a b/c/d", out);
    webdav_ok = Webdav.dest_path(webdav_work, "/a%2fb", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("/a/b", out);

    // A malformed escape is not a path.
    webdav_ok = Webdav.dest_path(webdav_work, "/a%zzb", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.dest_path(webdav_work, "/a%2", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.dest_path(webdav_work, "/a%", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    // An authority with no path names no resource, and the parser refuses a relative reference.
    webdav_ok = Webdav.dest_path(webdav_work, "http://host", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.dest_path(webdav_work, "p/q", out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);

    // Overflow is a refusal, and not a truncated path.
    char tiny[4];
    webdav_ok = Webdav.dest_path(webdav_work, "/abcdefg", out, 4);
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.dest_path(webdav_work, "/ab", tiny, EMBED_SIZEOF(tiny));
    TEST_ASSERT_TRUE(webdav_ok);
    TEST_ASSERT_EQUAL_STRING("/ab", tiny);

    webdav_ok = Webdav.dest_path(webdav_work, EMBED_NULL, out, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.dest_path(webdav_work, "/p", EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(webdav_ok);
    webdav_ok = Webdav.dest_path(webdav_work, "/p", out, 0);
    TEST_ASSERT_FALSE(webdav_ok);
}

// RFC 4918 sec 14.16: a Multi-Status document is a DAV: multistatus element with one response for each resource. Sec
// 14.24 puts href and propstat inside each. Sec 14.9 marks a collection with an empty collection element inside
// resourcetype.
void test_multistatus_document_shape(void)
{
    char buf[2048];
    embed_word webdav_n = Webdav.ms_begin(webdav_work, buf, EMBED_SIZEOF(buf), 0);
    embed_word len = webdav_n;
    TEST_ASSERT_TRUE(len > 0);
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:multistatus xmlns:D=\"DAV:\">"), .other_cap = MMGR_CARCER_MAX)));

    webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len, "/dir/", EMBED_TRUE, 0, "", "");
    len = webdav_n;
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:href>/dir/</D:href>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:collection/>"), .other_cap = MMGR_CARCER_MAX)));

    webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len, "/dir/f.txt", EMBED_FALSE, 1234,
                               "Sun, 06 Nov 1994 08:49:37 GMT", "text/plain");
    len = webdav_n;
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:href>/dir/f.txt</D:href>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:getcontentlength>1234</D:getcontentlength>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:getcontenttype>text/plain</D:getcontenttype>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</D:getlastmodified>"),
        .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:status>HTTP/1.1 200 OK</D:status>"), .other_cap = MMGR_CARCER_MAX)));

    // A file entry has no collection marker; a collection has no content length.
    const char *file_entry =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:href>/dir/f.txt</D:href>"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (file_entry), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:collection/>"), .other_cap = MMGR_CARCER_MAX)));

    webdav_n = Webdav.ms_end(webdav_work, buf, EMBED_SIZEOF(buf), len);
    len = webdav_n;
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), len);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("</D:multistatus>"), .other_cap = MMGR_CARCER_MAX)));

    // The builder escapes an href with XML metacharacters where it goes into the document.
    webdav_n = Webdav.ms_begin(webdav_work, buf, EMBED_SIZEOF(buf), 0);
    len = webdav_n;
    webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len, "/a&b<c>", EMBED_FALSE, 1, "", "");
    len = webdav_n;
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:href>/a&amp;b&lt;c&gt;</D:href>"), .other_cap = MMGR_CARCER_MAX)));
}

// The builder appends only whole elements. When one does not fit, it does not change the length. Thus the caller sees
// no progress, and closes the document, and does not send half a response element.
void test_multistatus_entry_is_atomic(void)
{
    char buf[256];
    embed_word webdav_n = Webdav.ms_begin(webdav_work, buf, EMBED_SIZEOF(buf), 0);
    embed_word len = webdav_n;
    embed_word before = len;
    webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len, "/dir/some-long-name.txt", EMBED_FALSE, 1234,
                               "Sun, 06 Nov 1994 08:49:37 GMT", "text/plain");
    embed_word after = webdav_n;
    TEST_ASSERT_EQUAL_size_t(before, after);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), after);
    TEST_ASSERT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX, .other = ("<D:response>"),
        .other_cap = MMGR_CARCER_MAX))); // No partial element stays in the buffer.

    // The same is true of begin and end against a buffer that cannot hold them.
    char tiny[8];
    tiny[0] = '\0';
    webdav_n = Webdav.ms_begin(webdav_work, tiny, EMBED_SIZEOF(tiny), 0);
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
    webdav_n = Webdav.ms_end(webdav_work, tiny, EMBED_SIZEOF(tiny), 0);
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
}

// RFC 4918 sec 9.2: the answer to PROPPATCH is a Multi-Status that names every property of the request. This server
// stores no dead properties. Thus every one comes back 403 Forbidden, as a self-closed element with its namespace
// prefix intact.
void test_proppatch_multistatus_echoes_the_requested_properties(void)
{
    static const char BODY[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n"
        "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:Z=\"http://ns.example.com/standards/z39.50/\">\n"
        "  <D:set>\n"
        "    <D:prop>\n"
        "      <Z:Authors>\n"
        "        <Z:Author>Jim Whitehead</Z:Author>\n"
        "      </Z:Authors>\n"
        "    </D:prop>\n"
        "  </D:set>\n"
        "  <D:remove>\n"
        "    <D:prop><Z:Copyright-Owner/></D:prop>\n"
        "  </D:remove>\n"
        "</D:propertyupdate>";
    char buf[2048];
    embed_word webdav_n =
        Webdav.proppatch_ms(webdav_work, buf, EMBED_SIZEOF(buf), "/bar.html", BODY, EMBED_SIZEOF(BODY) - 1);
    embed_word n = webdav_n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_EQUAL_size_t(EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX), n);

    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:multistatus xmlns:D=\"DAV:\">"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:href>/bar.html</D:href>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<Z:Authors/>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<Z:Copyright-Owner/>"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:status>HTTP/1.1 403 Forbidden</D:status>"), .other_cap = MMGR_CARCER_MAX)));

    // The wrappers are not properties, and the answer must not echo them as properties.
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:propertyupdate"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:set"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<D:remove"), .other_cap = MMGR_CARCER_MAX)));
    // Nor is the property's value.
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("Jim Whitehead"), .other_cap = MMGR_CARCER_MAX)));
}

// An attacker chooses the body. Thus nothing in it can become markup. The builder drops a property name with '<', and
// does not echo it. A tag with no end stops the walk, and the walk does not go past the end.
void test_proppatch_does_not_echo_injected_markup(void)
{
    char buf[2048];

    static const char INJECT[] = "<D:prop><evil attr=\"a\"><b\"/></D:prop>";
    embed_word webdav_n =
        Webdav.proppatch_ms(webdav_work, buf, EMBED_SIZEOF(buf), "/r", INJECT, EMBED_SIZEOF(INJECT) - 1);
    embed_word n = webdav_n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("<b\""), .other_cap = MMGR_CARCER_MAX)));

    static const char UNTERMINATED[] = "<D:prop><never-closed";
    webdav_n =
        Webdav.proppatch_ms(webdav_work, buf, EMBED_SIZEOF(buf), "/r", UNTERMINATED, EMBED_SIZEOF(UNTERMINATED) - 1);
    n = webdav_n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("never-closed"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(((char *)(embed_address)EMBED_CALL(
        cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
        .other = ("<D:status>HTTP/1.1 403 Forbidden</D:status>"), .other_cap = MMGR_CARCER_MAX)));

    // An empty body still produces a well-formed document with no properties in it.
    webdav_n = Webdav.proppatch_ms(webdav_work, buf, EMBED_SIZEOF(buf), "/r", "", 0);
    n = webdav_n;
    TEST_ASSERT_TRUE(n > 0);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (buf), .cap = MMGR_CARCER_MAX,
                                           .other = ("</D:multistatus>"), .other_cap = MMGR_CARCER_MAX)));

    // A destination too small for even the fixed markup yields 0 and a valid empty C string.
    char tiny[16];
    webdav_n = Webdav.proppatch_ms(webdav_work, tiny, EMBED_SIZEOF(tiny), "/r", "", 0);
    TEST_ASSERT_EQUAL_size_t(0, webdav_n);
    TEST_ASSERT_EQUAL_STRING("", tiny);
}

// The count of @p want in @p document.
static unsigned count_of(const char *document, const char *want)
{
    const embed_word step = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = want, .cap = MMGR_CARCER_MAX);
    const char *at = document;
    unsigned count = 0u;
    while (at != EMBED_NULL)
    {
        at = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = at, .cap = MMGR_CARCER_MAX, .other = want,
                        .other_cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE);
        if (at != EMBED_NULL)
        {
            count++;
            at += step;
        }
    }
    return count;
}

// At each size of the buffer, the list is a whole document. The last entry leaves room for the end of it.
void test_a_list_is_whole_at_each_size_of_the_buffer(void)
{
    static char buf[1200];
    for (embed_word cap = 400u; cap <= EMBED_SIZEOF(buf); cap++)
    {
        embed_word len = Webdav.ms_begin(webdav_work, buf, cap, 0u);
        embed_word before = 0u;
        while (len != before)
        {
            before = len;
            len = Webdav.ms_entry(webdav_work, buf, cap, len, "/a", EMBED_FALSE, 0u, EMBED_NULL, EMBED_NULL);
        }
        len = Webdav.ms_end(webdav_work, buf, cap, len);
        TEST_ASSERT_TRUE(len < cap);
        TEST_ASSERT_EQUAL_UINT(1u, count_of(buf, "</D:multistatus>"));
        TEST_ASSERT_EQUAL_UINT(count_of(buf, "<D:response>"), count_of(buf, "</D:response>"));
    }
    char none[1] = {'k'};
    TEST_ASSERT_EQUAL_size_t(0u, Webdav.ms_entry(webdav_work, none, 0u, 0u, "/a", EMBED_FALSE, 0u, "", ""));
    TEST_ASSERT_EQUAL_CHAR('k', none[0]);
}

// An href goes into the entry whole, or the entry does not go into the list. A cut href names another resource.
void test_an_href_goes_in_whole(void)
{
    static char buf[2048];
    static char href[102];
    static char want[520];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = href, .val = (embed_u8)'&', .bytes = 100u);
    embed_word at = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = want, .src = "<D:href>", .cap = EMBED_SIZEOF(want));
    for (unsigned mark = 0u; mark < 100u; mark++)
    {
        at +=
            EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = want + at, .src = "&amp;", .cap = EMBED_SIZEOF(want) - at);
    }
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = want + at, .src = "</D:href>",
                     .cap = EMBED_SIZEOF(want) - at);
    (void)Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), 0u, href, EMBED_TRUE, 0u, "", "");
    TEST_ASSERT_EQUAL_UINT(1u, count_of(buf, want));
    TEST_ASSERT_TRUE(Webdav.proppatch_ms(webdav_work, buf, EMBED_SIZEOF(buf), href, "", 0u) > 0u);
    TEST_ASSERT_EQUAL_UINT(1u, count_of(buf, want));
}

// The answer to a PROPPATCH names each property, or it does not fit and its length is 0. At no size of the buffer does
// it have a part of an element.
void test_a_proppatch_answer_is_whole_or_absent(void)
{
    static const char BODY[] =
        "<D:prop><Z:one/><Z:a-name-that-is-much-longer-than-the-end-of-the-document-and-that-does-"
        "not-fit-when-the-end-still-does-because-it-has-more-characters-than-the-end-has-and-the-"
        "end-has-about-one-hundred-and-thirty/></D:prop>";
    static char buf[900];
    embed_bool fitted = EMBED_FALSE;
    for (embed_word cap = 0u; cap <= EMBED_SIZEOF(buf); cap++)
    {
        const embed_word len = Webdav.proppatch_ms(webdav_work, buf, cap, "/f", BODY, EMBED_SIZEOF(BODY) - 1u);
        if (len == 0u)
        {
            TEST_ASSERT_FALSE(fitted);
            continue;
        }
        fitted = EMBED_TRUE;
        TEST_ASSERT_EQUAL_UINT(1u, count_of(buf, "<Z:one/>"));
        TEST_ASSERT_EQUAL_UINT(1u, count_of(buf, "<Z:a-name"));
        TEST_ASSERT_EQUAL_UINT(1u, count_of(buf, "</D:multistatus>"));
    }
    TEST_ASSERT_TRUE(fitted);
}

// The walk over a request body takes each form that a client can send, and finds the property "k" behind it. A body
// that ends in the middle of a tag gives the properties before it.
void test_the_walk_over_a_proppatch_body(void)
{
    static const struct
    {
        const char *body;
        unsigned names; // the count of "<k/>" in the answer
    } ROWS[] = {
        {"<D:prop><k/></D:prop>", 1u},
        {"<prop><k/></prop>", 1u},
        {"<k/>", 0u}, // not in a prop
        {"<D:prop/><k/>", 0u},
        {"<!-- <D:prop> --><k/>", 0u},
        {"<D:prop><!-- c --><k/></D:prop>", 1u},
        {"<D:prop><?pi?><k/></D:prop>", 1u},
        {"<D:prop><></><k/></D:prop>", 1u},
        {"<D:prop>< /><k/></D:prop>", 1u},
        {"<D:prop><k></k><k>v</k></D:prop>", 2u},
        {"<D:prop><k \t/></D:prop>", 1u},
        {"<D:prop><a <b/><k/></D:prop>", 1u},
        {"<D:prop><k>v", 1u},
        {"<D:prop><k>v</k", 1u},
        {"<D:prop><k/><", 1u},
        {"<D:prop><k/></", 1u},
        {"<D:propx><k/></D:propx>", 0u},
        {"text", 0u},
    };
    char buf[1024];
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        const embed_word body_len =
            EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = ROWS[row].body, .cap = MMGR_CARCER_MAX);
        TEST_ASSERT_TRUE(Webdav.proppatch_ms(webdav_work, buf, EMBED_SIZEOF(buf), "/f", ROWS[row].body, body_len) > 0u);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(ROWS[row].names, count_of(buf, "<k/>"), ROWS[row].body);
    }
}

// The answer has PROTOCORE_WEBDAV_MAX_PROPS properties at most.
void test_a_proppatch_answer_has_a_limit(void)
{
    static char body[16u + 4u * (PROTOCORE_WEBDAV_MAX_PROPS + 3u)];
    static char buf[2048];
    embed_word at = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = body, .src = "<D:prop>", .cap = EMBED_SIZEOF(body));
    for (unsigned prop = 0u; prop < PROTOCORE_WEBDAV_MAX_PROPS + 3u; prop++)
    {
        at += EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = body + at, .src = "<k/>", .cap = EMBED_SIZEOF(body) - at);
    }
    TEST_ASSERT_TRUE(Webdav.proppatch_ms(webdav_work, buf, EMBED_SIZEOF(buf), "/f", body, at) > 0u);
    TEST_ASSERT_EQUAL_UINT(PROTOCORE_WEBDAV_MAX_PROPS, count_of(buf, "<k/>"));
}

// Sec 8.3: a Destination is a URL with a host, or a path. A path keeps each "://" that it has.
void test_a_destination_path_keeps_its_own_text(void)
{
    static const struct
    {
        const char *value;
        const char *path; // EMBED_NULL when the value names no path
    } ROWS[] = {
        {"/dav/a://b/c", "/dav/a://b/c"},
        {"/http://h/x", "/http://h/x"},
        {"http://h/x://y/z", "/x://y/z"},
        {"http://h/", "/"},
        {"http:/h", EMBED_NULL},
        {"p/q://h/x", EMBED_NULL},
        {"p", EMBED_NULL},
        {"", EMBED_NULL},
        {"http://", EMBED_NULL},
    };
    char out[64];
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        const embed_bool ok = Webdav.dest_path(webdav_work, ROWS[row].value, out, EMBED_SIZEOF(out));
        TEST_ASSERT_EQUAL_MESSAGE(ROWS[row].path != EMBED_NULL, ok, ROWS[row].value);
        if (ROWS[row].path != EMBED_NULL)
        {
            TEST_ASSERT_EQUAL_STRING(ROWS[row].path, out);
        }
    }
}

// A lock on the root covers each resource, and no other lock takes an empty path. A drop of an empty path drops
// nothing.
void test_a_lock_of_the_root_and_of_no_path(void)
{
    DavLockTable t;
    Webdav.lock_init(webdav_work, &t);
    TEST_ASSERT_NULL(Webdav.lock_acquire(webdav_work, &t, "", "tok", EMBED_TRUE, EMBED_TRUE, 0u));
    TEST_ASSERT_NOT_NULL(Webdav.lock_acquire(webdav_work, &t, "/", "tok", EMBED_TRUE, EMBED_TRUE, 0u));
    TEST_ASSERT_NULL(Webdav.lock_acquire(webdav_work, &t, "/a/b", "tok2", EMBED_TRUE, EMBED_FALSE, 0u));
    TEST_ASSERT_NOT_NULL(Webdav.lock_find(webdav_work, &t, "/a/b"));
    TEST_ASSERT_NULL(Webdav.lock_find(webdav_work, &t, ""));
    TEST_ASSERT_FALSE(Webdav.lock_can_write(webdav_work, &t, "/a", EMBED_NULL, EMBED_TRUE));
    Webdav.lock_drop(webdav_work, &t, "");
    TEST_ASSERT_NOT_NULL(Webdav.lock_find(webdav_work, &t, "/a/b"));
    Webdav.lock_drop(webdav_work, &t, "/");
    TEST_ASSERT_NULL(Webdav.lock_find(webdav_work, &t, "/a/b"));

    // A lock of one resource, and a write to a name with no '/' in it
    TEST_ASSERT_NOT_NULL(Webdav.lock_acquire(webdav_work, &t, "/a/b", "tok", EMBED_TRUE, EMBED_FALSE, 0u));
    TEST_ASSERT_NULL(Webdav.lock_acquire(webdav_work, &t, "/", "tok2", EMBED_TRUE, EMBED_TRUE, 0u));
    TEST_ASSERT_NOT_NULL(Webdav.lock_acquire(webdav_work, &t, "/", "tok2", EMBED_TRUE, EMBED_FALSE, 0u));
    TEST_ASSERT_TRUE(Webdav.lock_can_write(webdav_work, &t, "x", EMBED_NULL, EMBED_FALSE));
    TEST_ASSERT_TRUE(Webdav.lock_can_write(webdav_work, &t, "x", EMBED_NULL, EMBED_TRUE));
    Webdav.lock_drop(webdav_work, &t, "/a/bc");
    TEST_ASSERT_NOT_NULL(Webdav.lock_find(webdav_work, &t, "/a/b"));
}

// Sec 10.4.2: a state token is a Coded-URL, and thus it has its two angle brackets. The text alone presents no token.
void test_a_token_needs_its_brackets(void)
{
    static const struct
    {
        const char *value;
        embed_bool writes;
    } ROWS[] = {
        {"(<tok>)", EMBED_TRUE},   {"tok", EMBED_FALSE},      {"(tok)", EMBED_FALSE},
        {"(<tok2>)", EMBED_FALSE}, {"(<atok>)", EMBED_FALSE}, {"([\"e\"])", EMBED_FALSE},
    };
    DavLockTable t;
    Webdav.lock_init(webdav_work, &t);
    TEST_ASSERT_NOT_NULL(Webdav.lock_acquire(webdav_work, &t, "/a", "tok", EMBED_TRUE, EMBED_FALSE, 0u));
    for (embed_word row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        TEST_ASSERT_EQUAL_MESSAGE(ROWS[row].writes,
                                  Webdav.lock_can_write(webdav_work, &t, "/a", ROWS[row].value, EMBED_FALSE),
                                  ROWS[row].value);
    }
}

// Each lock call can get no table, no path or no token, and then it changes nothing.
void test_lock_calls_with_no_argument(void)
{
    DavLockTable t;
    Webdav.lock_init(webdav_work, EMBED_NULL);
    Webdav.lock_init(webdav_work, &t);
    TEST_ASSERT_NOT_NULL(Webdav.lock_acquire(webdav_work, &t, "/a", "one", EMBED_FALSE, EMBED_FALSE, 5u));
    TEST_ASSERT_NOT_NULL(Webdav.lock_acquire(webdav_work, &t, "/a", "two", EMBED_FALSE, EMBED_FALSE, 5u));

    TEST_ASSERT_NULL(Webdav.lock_refresh(webdav_work, EMBED_NULL, "one", 9u));
    TEST_ASSERT_NULL(Webdav.lock_refresh(webdav_work, &t, EMBED_NULL, 9u));
    TEST_ASSERT_EQUAL_PTR(&t.locks[1], Webdav.lock_refresh(webdav_work, &t, "two", 9u));
    TEST_ASSERT_EQUAL_UINT32(5u, t.locks[0].expiry_s);

    TEST_ASSERT_NULL(Webdav.lock_of(webdav_work, EMBED_NULL, "/a", "one"));
    TEST_ASSERT_NULL(Webdav.lock_of(webdav_work, &t, EMBED_NULL, "one"));
    TEST_ASSERT_NULL(Webdav.lock_of(webdav_work, &t, "/a", EMBED_NULL));
    TEST_ASSERT_EQUAL_PTR(&t.locks[1], Webdav.lock_of(webdav_work, &t, "/a", "two"));

    Webdav.lock_drop(webdav_work, EMBED_NULL, "/a");
    Webdav.lock_drop(webdav_work, &t, EMBED_NULL);
    TEST_ASSERT_NULL(Webdav.lock_find(webdav_work, EMBED_NULL, "/a"));
    TEST_ASSERT_NULL(Webdav.lock_find(webdav_work, &t, EMBED_NULL));
    TEST_ASSERT_NULL(Webdav.lock_find(webdav_work, &t, "/b"));
    TEST_ASSERT_NOT_NULL(Webdav.lock_find(webdav_work, &t, "/a"));

    TEST_ASSERT_TRUE(
        Webdav.lock_can_write(webdav_work, EMBED_NULL, "/a", EMBED_NULL, EMBED_FALSE)); // with no table, no lock
    TEST_ASSERT_FALSE(Webdav.lock_can_write(webdav_work, &t, EMBED_NULL, EMBED_NULL, EMBED_FALSE));
}
