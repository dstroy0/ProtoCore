// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// auth/auth.c (RFC 4252, RFC 4256): the authentication protocol - its request and reply shapes,
// the "publickey" method, and the "keyboard-interactive" exchange. The dispatch cases route each message number
// through the phases of the connection, and count the failures to the bound of RFC 4252 sec 4.

#include "cellularum_laboro/cellularum_laboro.h"
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/transport/phase_machine/phase_machine.h" // the phases a dispatch reads
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#include "server/clock/clock.h"        // Clock.millis(): refresh the stamp auth.c judges the cooldown against
#include "server/core/worker/worker.h" // protocore_plain_guard(): the cellblock of the signed data
#include "spatium/spatium.h"
#include "ssh_auth_vectors.h"
#include <Arduino.h> // set_millis(): time travel past the change cooldown
#include <unity.h>

static int auth_parse_request(const embed_u8 *payload, embed_word len, SshAuthReq *req)
{
    SshAuthV.msg.payload = payload;
    SshAuthV.msg.len = len;
    SshAuthV.req = req;
    SshAuth.parse_request(protocore_ssh_auth_span());
    return SshAuthV.i32;
}

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
// RFC 4256 sec 3.4. The member exists only in a build with the method. Thus the same gate holds the helper and
// the calls to it.
static int auth_handle_info_response(embed_u8 slot, const embed_u8 *payload, embed_word len, embed_u8 *out,
                                     embed_word *out_len, embed_word cap)
{
    SshAuthV.slot = slot;
    SshAuthV.msg.payload = payload;
    SshAuthV.msg.len = len;
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = cap;
    SshAuth.handle_info_response(protocore_ssh_auth_span());
    if (out_len)
    {
        *out_len = SshAuthV.out_args.out_len;
    }
    return SshAuthV.i32;
}
#endif // PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE

static int auth_build_failure(embed_u8 *out, embed_word *out_len, embed_word cap, embed_bool partial)
{
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = cap;
    SshAuthV.partial = partial;
    SshAuth.build_failure(protocore_ssh_auth_span());
    if (out_len)
    {
        *out_len = SshAuthV.out_args.out_len;
    }
    return SshAuthV.i32;
}

static int auth_build_success(embed_u8 *out, embed_word *out_len, embed_word cap)
{
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = cap;
    SshAuth.build_success(protocore_ssh_auth_span());
    if (out_len)
    {
        *out_len = SshAuthV.out_args.out_len;
    }
    return SshAuthV.i32;
}

// The publickey USERAUTH_REQUEST body writer, reached through the auth namespace.
static void auth_write_publickey_request(mmgr_span *w, const embed_u8 *sid, embed_word sid_len, const char *user,
                                         const char *service, const char *pk_algo, const embed_u8 *pk_blob,
                                         embed_word pk_len)
{
    SshAuthV.out_args.w = w;
    SshAuthV.userauth.sid = sid;
    SshAuthV.userauth.sid_len = sid_len;
    SshAuthV.userauth.user = user;
    SshAuthV.userauth.service = service;
    SshAuthV.userauth.pk_algo = pk_algo;
    SshAuthV.userauth.pk_blob = pk_blob;
    SshAuthV.userauth.pk_len = pk_len;
    SshAuth.write_publickey_request(protocore_ssh_auth_span());
}

// The userauth layer, reached through its namespace: set the members a call reads, invoke it, take
// the outcome off the same handle.
static void auth_reset(embed_u8 slot)
{
    SshAuthV.slot = slot;
    SshAuth.reset(protocore_ssh_auth_span());
}

static void auth_set_password_cb(SshPasswordCb cb)
{
    SshAuthV.cbs.password_cb = cb;
    SshAuth.set_password_cb(protocore_ssh_auth_span());
}

static void auth_set_password_change_cb(SshPasswordChangeCb cb)
{
    SshAuthV.cbs.password_change_cb = cb;
    SshAuth.set_password_change_cb(protocore_ssh_auth_span());
}

static void auth_pw_change_report(embed_u8 slot, embed_bool ok)
{
    SshAuthV.slot = slot;
    SshAuthV.ok = ok;
    SshAuth.pw_change_report(protocore_ssh_auth_span());
}

static int auth_handle_request(embed_u8 slot, const embed_u8 *payload, embed_word len, embed_u8 *out,
                               embed_word *out_len, embed_word cap)
{
    SshAuthV.slot = slot;
    SshAuthV.msg.payload = payload;
    SshAuthV.msg.len = len;
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = cap;
    SshAuth.handle_request(protocore_ssh_auth_span());
    if (out_len)
    {
        *out_len = SshAuthV.out_args.out_len;
    }
    return SshAuthV.i32;
}

static embed_bool s_change_seen;
static embed_u32 s_clock;

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
static char s_seen_user[SSH_AUTH_USER_MAX];
static char s_seen_pass[SSH_AUTH_PASS_MAX];
static embed_bool s_answer;
static int s_calls;
#endif

static embed_word put_str(embed_u8 *p, embed_word off, const char *s, embed_u32 n)
{
    p[off] = (embed_u8)(n >> 24);
    p[off + 1] = (embed_u8)(n >> 16);
    p[off + 2] = (embed_u8)(n >> 8);
    p[off + 3] = (embed_u8)n;
    for (embed_u32 k = 0; k < n; k++)
    {
        p[off + 4 + k] = (embed_u8)s[k];
    }
    return off + 4 + n;
}

static embed_word put_cstr(embed_u8 *p, embed_word off, const char *s)
{
    embed_u32 n = 0;
    while (s[n] != 0)
    {
        n++;
    }
    return put_str(p, off, s, n);
}

static embed_u32 rd32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

static embed_word build_req_head(embed_u8 *p, const char *user, const char *service, const char *method)
{
    p[0] = SSH_MSG_USERAUTH_REQUEST;
    embed_word n = put_cstr(p, 1, user);
    n = put_cstr(p, n, service);
    return put_cstr(p, n, method);
}

static embed_word put_sig_blob(embed_u8 *p, embed_word off, const char *fmt, const char *raw, embed_u32 raw_len)
{
    embed_u8 inner[128];
    embed_word io = put_cstr(inner, 0, fmt);
    io = put_str(inner, io, raw, raw_len);
    return put_str(p, off, (const char *)inner, (embed_u32)io);
}

static void change_cb(embed_u8 slot, const char *user, const char *oldpw, const char *newpw)
{
    (void)slot;
    (void)user;
    (void)oldpw;
    (void)newpw;
    s_change_seen = EMBED_TRUE; // returns at once; the outcome arrives via pw_change_report()
}

static embed_word build_pw_change(embed_u8 *p, const char *oldpw, const char *newpw)
{
    embed_word n = build_req_head(p, "root", "ssh-connection", "password");
    p[n++] = 1; // boolean TRUE: change request
    n = put_cstr(p, n, oldpw);
    return put_cstr(p, n, newpw);
}

static void clock_past_cooldown(void)
{
    s_clock += PROTOCORE_SSH_PW_CHANGE_COOLDOWN_MS + 1u;
    set_millis(s_clock);
    // auth.c judges the cooldown against Clock.ms, the stamp one read of the source leaves behind.
    // The dispatch loop refreshes it once a pass. There is no loop here. Thus moving the mock counter
    // alone leaves the library reading the previous instant.
    Clock.millis(Clock.internal);
}

static embed_u32 rd_u32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

static embed_word blob_of(embed_u8 *p, const char *type, embed_u32 type_len)
{
    embed_word n = put_str(p, 0, type, type_len);
    return put_str(p, n, "\x01\x02\x03\x04", 4); // stand-in for the other fields of the type
}

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE

static embed_bool pw_cb(const char *user, const char *pass)
{
    s_calls++;
    embed_word k = 0;
    for (; user != EMBED_NULL && user[k] != '\0' && k + 1 < EMBED_SIZEOF(s_seen_user); k++)
    {
        s_seen_user[k] = user[k];
    }
    s_seen_user[k] = '\0';
    for (k = 0; pass != EMBED_NULL && pass[k] != '\0' && k + 1 < EMBED_SIZEOF(s_seen_pass); k++)
    {
        s_seen_pass[k] = pass[k];
    }
    s_seen_pass[k] = '\0';
    return s_answer;
}

static embed_word put_u32(embed_u8 *p, embed_word off, embed_u32 v)
{
    p[off] = (embed_u8)(v >> 24);
    p[off + 1] = (embed_u8)(v >> 16);
    p[off + 2] = (embed_u8)(v >> 8);
    p[off + 3] = (embed_u8)v;
    return off + 4;
}

static embed_word strlen_of(const char *s)
{
    embed_word n = 0;
    while (s[n] != '\0')
    {
        n++;
    }
    return n;
}

static embed_word build_kbdint_request(embed_u8 *p, const char *user, const char *submethods)
{
    embed_word n = 0;
    p[n++] = SSH_MSG_USERAUTH_REQUEST;
    n = put_str(p, n, user, (embed_u32)strlen_of(user));
    n = put_str(p, n, "ssh-connection", 14);
    n = put_str(p, n, "keyboard-interactive", 20);
    n = put_str(p, n, "", 0); // language tag
    return put_str(p, n, submethods, (embed_u32)strlen_of(submethods));
}

static embed_word build_info_response(embed_u8 *p, embed_u32 num, const char *const *responses)
{
    embed_word n = 0;
    p[n++] = SSH_MSG_USERAUTH_INFO_RESPONSE;
    n = put_u32(p, n, num);
    for (embed_u32 k = 0; k < num; k++)
    {
        n = put_str(p, n, responses[k], (embed_u32)strlen_of(responses[k]));
    }
    return n;
}

static embed_word arm(const char *user, embed_u8 *out, embed_word cap)
{
    embed_u8 req[128];
    const embed_word rn = build_kbdint_request(req, user, "");
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, req, rn, out, &olen, cap));
    return olen;
}

#endif

void setUp(void)
{
    ssh_transport_init(0);
    ssh_pkt_init(0);
    auth_reset(0);
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    auth_set_password_cb(pw_cb);
    s_seen_user[0] = '\0';
    s_seen_pass[0] = '\0';
    s_answer = EMBED_TRUE;
    s_calls = 0;
#endif
}
void tearDown(void)
{
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    auth_set_password_cb(EMBED_NULL);
#endif
}

static void test_sec5_common_fields_are_parsed(void)
{
    embed_u8 p[128];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "none");

    TEST_ASSERT_EQUAL_INT(0, auth_parse_request(p, n, &req));
    TEST_ASSERT_EQUAL_STRING("root", req.user);
    TEST_ASSERT_EQUAL_STRING("ssh-connection", req.service);
    TEST_ASSERT_EQUAL_STRING("none", req.method);
}

static void test_sec5_wrong_message_number_is_refused(void)
{
    embed_u8 p[128];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "none");
    p[0] = SSH_MSG_USERAUTH_SUCCESS;

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
}

static void test_sec5_truncation_at_each_field_is_refused(void)
{
    embed_u8 p[128];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "none");

    for (embed_word cut = 1; cut < n; cut++)
    {
        TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, cut, &req));
    }
}

static void test_sec5_empty_payload_is_refused(void)
{
    SshAuthReq req;
    embed_u8 p[1] = {0};

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, 0, &req));
}

static void test_sec5_overlong_user_name_is_refused(void)
{
    embed_u8 p[1024];
    SshAuthReq req;
    char big[SSH_AUTH_USER_MAX + 64];
    for (embed_word k = 0; k < EMBED_SIZEOF(big) - 1u; k++)
    {
        big[k] = 'u';
    }
    big[EMBED_SIZEOF(big) - 1u] = 0;

    embed_word n = build_req_head(p, big, "ssh-connection", "none");
    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
}

static void test_sec5_length_header_beyond_payload_is_refused(void)
{
    embed_u8 p[64];
    SshAuthReq req;
    p[0] = SSH_MSG_USERAUTH_REQUEST;
    p[1] = 0x7Fu; // a user-name length near 2 GB
    p[2] = 0xFFu;
    p[3] = 0xFFu;
    p[4] = 0xFFu;

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, EMBED_SIZEOF(p), &req));
}

static void test_sec5_2_none_carries_no_method_fields(void)
{
    embed_u8 p[128];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "none");

    TEST_ASSERT_EQUAL_INT(0, auth_parse_request(p, n, &req));
    TEST_ASSERT_EQUAL_STRING("none", req.method);
    TEST_ASSERT_FALSE(req.is_password);
    TEST_ASSERT_FALSE(req.is_pubkey);
    TEST_ASSERT_FALSE(req.is_kbdint);
}

static void test_sec8_password_request_is_parsed(void)
{
    embed_u8 p[192];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "password");
    p[n++] = 0; // boolean FALSE: not a change request
    n = put_cstr(p, n, "hunter2");

    TEST_ASSERT_EQUAL_INT(0, auth_parse_request(p, n, &req));
    TEST_ASSERT_TRUE(req.is_password);
    TEST_ASSERT_FALSE(req.is_pw_change);
    TEST_ASSERT_EQUAL_STRING("hunter2", req.password);
}

static void test_sec8_password_change_carries_both_passwords(void)
{
    embed_u8 p[256];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "password");
    p[n++] = 1; // boolean TRUE: change request
    n = put_cstr(p, n, "oldpass");
    n = put_cstr(p, n, "newpass");

    TEST_ASSERT_EQUAL_INT(0, auth_parse_request(p, n, &req));
    TEST_ASSERT_TRUE(req.is_password);
    TEST_ASSERT_TRUE(req.is_pw_change);
    TEST_ASSERT_EQUAL_STRING("oldpass", req.password);
    TEST_ASSERT_EQUAL_STRING("newpass", req.new_password);
}

static void test_sec8_change_without_new_password_is_refused(void)
{
    embed_u8 p[192];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "password");
    p[n++] = 1;
    n = put_cstr(p, n, "oldpass");

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
    // The caller drops a refused request, and nothing later wipes it.
    for (embed_word k = 0u; k < EMBED_SIZEOF(req.password); k++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, req.password[k], "a refused request keeps the old password");
    }
}

static void test_sec8_password_method_without_fields_is_refused(void)
{
    embed_u8 p[128];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "password");

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
}

static void test_sec8_empty_password_parses(void)
{
    embed_u8 p[128];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "password");
    p[n++] = 0;
    n = put_cstr(p, n, "");

    TEST_ASSERT_EQUAL_INT(0, auth_parse_request(p, n, &req));
    TEST_ASSERT_TRUE(req.is_password);
    TEST_ASSERT_EQUAL_STRING("", req.password);
}

static void test_sec7_query_form_has_no_signature(void)
{
    embed_u8 p[256];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "publickey");
    p[n++] = 0; // boolean FALSE: the "is this key acceptable" query
    n = put_cstr(p, n, "ssh-ed25519");
    n = put_str(p, n, "\x01\x02\x03\x04", 4);

    TEST_ASSERT_EQUAL_INT(0, auth_parse_request(p, n, &req));
    TEST_ASSERT_TRUE(req.is_pubkey);
    TEST_ASSERT_FALSE(req.has_signature);
    TEST_ASSERT_EQUAL_STRING("ssh-ed25519", req.pk_algo);
    TEST_ASSERT_EQUAL_UINT32(4u, req.pk_blob_len);
}

static void test_sec7_signed_form_reports_signature_and_covered_prefix(void)
{
    embed_u8 p[512];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "publickey");
    p[n++] = 1; // boolean TRUE: a real attempt
    n = put_cstr(p, n, "ssh-ed25519");
    n = put_str(p, n, "\x01\x02\x03\x04", 4);
    embed_word before_sig = n;
    n = put_sig_blob(p, n, "ssh-ed25519", "\x09\x08\x07\x06\x05", 5);

    TEST_ASSERT_EQUAL_INT(0, auth_parse_request(p, n, &req));
    TEST_ASSERT_TRUE(req.is_pubkey);
    TEST_ASSERT_TRUE(req.has_signature);
    TEST_ASSERT_EQUAL_UINT32(5u, req.signature_len);
    TEST_ASSERT_EQUAL_PTR(p, req.signed_prefix);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)before_sig, (embed_u32)req.signed_prefix_len);
}

static void test_sec6_6_signature_without_a_format_identifier_is_refused(void)
{
    embed_u8 p[512];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "publickey");
    p[n++] = 1;
    n = put_cstr(p, n, "ssh-ed25519");
    n = put_str(p, n, "\x01\x02\x03\x04", 4);
    n = put_str(p, n, "\x09\x08\x07", 3); // three raw bytes, not string || string

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
}

static void test_sec7_signature_promised_but_absent_is_refused(void)
{
    embed_u8 p[256];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "publickey");
    p[n++] = 1;
    n = put_cstr(p, n, "ssh-ed25519");
    n = put_str(p, n, "\x01\x02\x03\x04", 4);

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
}

static void test_sec7_missing_key_blob_is_refused(void)
{
    embed_u8 p[256];
    SshAuthReq req;
    embed_word n = build_req_head(p, "root", "ssh-connection", "publickey");
    p[n++] = 0;
    n = put_cstr(p, n, "ssh-ed25519");

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
}

static void test_sec7_overlong_algorithm_name_is_refused(void)
{
    embed_u8 p[512];
    SshAuthReq req;
    char big[SSH_AUTH_ALGO_MAX + 32];
    for (embed_word k = 0; k < EMBED_SIZEOF(big) - 1u; k++)
    {
        big[k] = 'a';
    }
    big[EMBED_SIZEOF(big) - 1u] = 0;

    embed_word n = build_req_head(p, "root", "ssh-connection", "publickey");
    p[n++] = 0;
    n = put_cstr(p, n, big);
    n = put_str(p, n, "\x01", 1);

    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
}

static void test_sec5_1_failure_has_type_namelist_and_partial_flag(void)
{
    embed_u8 out[128];
    embed_word len = 0;

    TEST_ASSERT_EQUAL_INT(0, auth_build_failure(out, &len, EMBED_SIZEOF(out), EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);

    embed_u32 nl = rd32(out + 1);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)len, 1u + 4u + nl + 1u); // type, name-list, boolean
    TEST_ASSERT_EQUAL_UINT8(0u, out[len - 1u]);
}

static void test_sec5_1_partial_success_flag_is_carried(void)
{
    embed_u8 out[128];
    embed_word len = 0;

    TEST_ASSERT_EQUAL_INT(0, auth_build_failure(out, &len, EMBED_SIZEOF(out), EMBED_TRUE));
    TEST_ASSERT_EQUAL_UINT8(1u, out[len - 1u]);

    TEST_ASSERT_EQUAL_INT(0, auth_build_failure(out, &len, EMBED_SIZEOF(out), EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(0u, out[len - 1u]);
}

static void test_sec5_2_none_is_not_offered_in_the_continue_list(void)
{
    embed_u8 out[128];
    embed_word len = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_build_failure(out, &len, EMBED_SIZEOF(out), EMBED_FALSE));

    embed_u32 nl = rd32(out + 1);
    char buf[96];
    TEST_ASSERT_TRUE(nl < EMBED_SIZEOF(buf));
    for (embed_u32 k = 0; k < nl; k++)
    {
        buf[k] = (char)out[5 + k];
    }
    buf[nl] = 0;

    // Walk the comma-separated names; none of them may be "none".
    const char *start = buf;
    for (embed_u32 k = 0; k <= nl; k++)
    {
        if (buf[k] == ',' || buf[k] == 0)
        {
            embed_word seg = (embed_word)(&buf[k] - start);
            embed_bool is_none =
                (seg == 4u) && start[0] == 'n' && start[1] == 'o' && start[2] == 'n' && start[3] == 'e';
            TEST_ASSERT_FALSE(is_none);
            start = &buf[k + 1];
        }
    }
}

static void test_sec5_1_continue_list_is_a_well_formed_name_list(void)
{
    embed_u8 out[128];
    embed_word len = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_build_failure(out, &len, EMBED_SIZEOF(out), EMBED_FALSE));

    embed_u32 nl = rd32(out + 1);
    const embed_u8 *names = out + 5;
    TEST_ASSERT_TRUE(nl > 0u);
    TEST_ASSERT_NOT_EQUAL(',', names[0]);
    TEST_ASSERT_NOT_EQUAL(',', names[nl - 1u]);
    for (embed_u32 k = 1; k < nl; k++)
    {
        if (names[k] == ',')
        {
            TEST_ASSERT_NOT_EQUAL(',', names[k - 1u]);
        }
    }
}

static void test_sec5_1_failure_into_an_undersized_buffer_is_refused(void)
{
    embed_u8 out[128];
    embed_word full = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_build_failure(out, &full, EMBED_SIZEOF(out), EMBED_FALSE));

    for (embed_word cap = 0; cap < full; cap++)
    {
        embed_word len = 0;
        TEST_ASSERT_EQUAL_INT(-1, auth_build_failure(out, &len, cap, EMBED_FALSE));
    }
}

static void test_sec5_1_success_is_a_single_byte(void)
{
    embed_u8 out[16];
    embed_word len = 0;

    TEST_ASSERT_EQUAL_INT(0, auth_build_success(out, &len, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT32(1u, (embed_u32)len);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_SUCCESS, out[0]);
}

static void test_sec5_1_success_needs_one_byte_of_room(void)
{
    embed_u8 out[16];
    embed_word len = 0;

    TEST_ASSERT_EQUAL_INT(-1, auth_build_success(out, &len, 0));
    TEST_ASSERT_EQUAL_INT(0, auth_build_success(out, &len, 1));
}

static void test_reset_clears_any_pending_password_change(void)
{
    auth_reset(0);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));
}

static void test_outcome_for_a_slot_with_no_change_in_flight_is_ignored(void)
{
    auth_reset(0);
    auth_pw_change_report(0, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));

    auth_reset(0);
    auth_pw_change_report(0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));
}

static void test_sec8_change_outcome_round_trip(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;

    auth_reset(0);
    auth_set_password_change_cb(change_cb);
    s_change_seen = EMBED_FALSE;
    clock_past_cooldown();

    embed_word n = build_pw_change(p, "oldpass", "newpass");
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(s_change_seen);

    // A change is in flight. Thus the module accepts the outcome. The take removes the outcome. Thus one change
    // gives one reply, and not a reply on each poll.
    auth_pw_change_report(0, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_OK, protocore_ssh_auth_pw_change_take(0));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));

    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

static void test_sec8_change_refusal_round_trip(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;

    auth_reset(0);
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();

    embed_word n = build_pw_change(p, "oldpass", "newpass");
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));

    auth_pw_change_report(0, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_FAIL, protocore_ssh_auth_pw_change_take(0));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));

    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

static void test_sec8_second_change_inside_the_cooldown_is_refused(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;

    auth_reset(0);
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();

    embed_word n = build_pw_change(p, "oldpass", "newpass");
    s_change_seen = EMBED_FALSE;
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(s_change_seen);

    // Answer the first change. The connection is then idle again. Then try again at the same clock.
    auth_pw_change_report(0, EMBED_TRUE);
    (void)protocore_ssh_auth_pw_change_take(0);

    s_change_seen = EMBED_FALSE;
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(s_change_seen);

    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

static void test_sec8_change_while_one_is_in_flight_is_refused(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;

    auth_reset(0);
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();

    embed_word n = build_pw_change(p, "oldpass", "newpass");
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));

    clock_past_cooldown(); // the cooldown is not what refuses this one
    s_change_seen = EMBED_FALSE;
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(s_change_seen);

    auth_pw_change_report(0, EMBED_FALSE);
    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

// RFC 4252 sec 5: a new request abandons the attempt before it. The change that the application still does then answers
// no request, on this connection and on the next one with the same number. After the report, a change can start again.
static void test_sec5_the_outcome_of_an_abandoned_change_answers_nothing(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    auth_reset(0);
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();
    const embed_word n = build_pw_change(p, "oldpass", "newpass");
    s_change_seen = EMBED_FALSE;
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(s_change_seen);

    clock_past_cooldown();
    auth_reset(0); // the connection closes, and a new one takes its number
    s_change_seen = EMBED_FALSE;
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE(s_change_seen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    auth_pw_change_report(0, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));

    clock_past_cooldown();
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(s_change_seen);
    auth_pw_change_report(0, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_OK, protocore_ssh_auth_pw_change_take(0));
    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

static void test_sec8_change_without_a_callback_is_refused(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;

    auth_reset(0);
    auth_set_password_change_cb(EMBED_NULL);
    clock_past_cooldown();

    embed_word n = build_pw_change(p, "oldpass", "newpass");
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));
    TEST_ASSERT_TRUE(out_len > 0u); // an answer went out
    auth_reset(0);
}

static void test_out_of_range_slot_is_ignored(void)
{
    auth_reset((embed_u8)MAX_SSH_CONNS);
    auth_pw_change_report((embed_u8)MAX_SSH_CONNS, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take((embed_u8)MAX_SSH_CONNS));
}

static void test_sec7_ed25519_name_with_its_own_blob(void)
{
    embed_u8 b[64];
    const embed_word n = blob_of(b, "ssh-ed25519", 11);
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("ssh-ed25519", b, (embed_u32)n));
}

static void test_sec7_ecdsa_name_with_its_own_blob(void)
{
    embed_u8 b[64];
    const embed_word n = blob_of(b, "ecdsa-sha2-nistp256", 19);
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("ecdsa-sha2-nistp256", b, (embed_u32)n));
}

static void test_sec7_both_rsa_names_take_an_ssh_rsa_blob(void)
{
    embed_u8 b[64];
    const embed_word n = blob_of(b, "ssh-rsa", 7);
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("rsa-sha2-256", b, (embed_u32)n));
    TEST_ASSERT_TRUE(ssh_pubkey_algo_supported("rsa-sha2-512", b, (embed_u32)n));
}

static void test_sec7_unsupported_algorithm_is_rejected(void)
{
    embed_u8 b[64];
    const embed_word n = blob_of(b, "ssh-dss", 7);
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-dss", b, (embed_u32)n));
}

static void test_sec7_bare_ssh_rsa_signature_name_is_rejected(void)
{
    embed_u8 b[64];
    const embed_word n = blob_of(b, "ssh-rsa", 7);
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-rsa", b, (embed_u32)n));
}

static void test_sec7_name_and_blob_must_agree(void)
{
    embed_u8 rsa[64], ed[64];
    const embed_word rn = blob_of(rsa, "ssh-rsa", 7);
    const embed_word en = blob_of(ed, "ssh-ed25519", 11);

    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", rsa, (embed_u32)rn));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("rsa-sha2-256", ed, (embed_u32)en));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ecdsa-sha2-nistp256", ed, (embed_u32)en));
}

static void test_sec7_truncated_blob_is_rejected(void)
{
    embed_u8 b[64];
    const embed_word n = blob_of(b, "ssh-ed25519", 11);
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", b, 8u)); // inside the type string
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", b, 3u)); // inside the length prefix
    (void)n;
}

static void test_sec7_wrong_type_length_is_rejected(void)
{
    embed_u8 b[64];
    (void)blob_of(b, "ssh-ed25519", 11);
    b[3] = 10; // claim a ten-byte type where the request offers an eleven-byte name
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", b, 32u));
}

static void test_sec7_null_arguments_are_rejected(void)
{
    embed_u8 b[64];
    const embed_word n = blob_of(b, "ssh-ed25519", 11);
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported(EMBED_NULL, b, (embed_u32)n));
    TEST_ASSERT_FALSE(ssh_pubkey_algo_supported("ssh-ed25519", EMBED_NULL, (embed_u32)n));
}

static void test_sec7_signed_data_field_order(void)
{
    embed_u8 pk[32];
    const embed_word pkn = blob_of(pk, "ssh-ed25519", 11);
    const embed_u8 sid[4] = {0xDE, 0xAD, 0xBE, 0xEF};

    embed_u8 buf[256];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = buf, .cap = EMBED_SIZEOF(buf));
    auth_write_publickey_request(&w, sid, EMBED_SIZEOF(sid), "root", "ssh-connection", "ssh-ed25519", pk, pkn);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));

    embed_word o = 0;
    TEST_ASSERT_EQUAL_UINT32(4u, rd_u32(buf + o)); // string session identifier
    o += 4;
    TEST_ASSERT_EQUAL_HEX8(0xDE, buf[o]);
    o += 4;
    TEST_ASSERT_EQUAL(SSH_MSG_USERAUTH_REQUEST, buf[o]); // byte
    o += 1;
    TEST_ASSERT_EQUAL_UINT32(4u, rd_u32(buf + o)); // string user name
    o += 4 + 4;
    TEST_ASSERT_EQUAL_UINT32(14u, rd_u32(buf + o)); // string service name
    o += 4 + 14;
    TEST_ASSERT_EQUAL_UINT32(9u, rd_u32(buf + o)); // string "publickey"
    o += 4 + 9;
    TEST_ASSERT_EQUAL_UINT8(1u, buf[o]); // boolean TRUE
    o += 1;
    TEST_ASSERT_EQUAL_UINT32(11u, rd_u32(buf + o)); // string algorithm name
    o += 4 + 11;
    TEST_ASSERT_EQUAL_UINT32((embed_u32)pkn, rd_u32(buf + o)); // string public key
    o += 4 + pkn;
    TEST_ASSERT_EQUAL_size_t(o, w.pos);
}

static void test_sec7_request_is_the_signed_data_without_the_session_id(void)
{
    embed_u8 pk[32];
    const embed_word pkn = blob_of(pk, "ssh-ed25519", 11);
    const embed_u8 sid[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    embed_u8 signed_data[256];
    mmgr_span sd = EMBED_CALL(spat.from, SpatiumCfg, .buf = signed_data, .cap = EMBED_SIZEOF(signed_data));
    auth_write_publickey_request(&sd, sid, EMBED_SIZEOF(sid), "user", "ssh-connection", "ssh-ed25519", pk, pkn);

    embed_u8 request[256];
    mmgr_span rq = EMBED_CALL(spat.from, SpatiumCfg, .buf = request, .cap = EMBED_SIZEOF(request));
    auth_write_publickey_request(&rq, EMBED_NULL, 0, "user", "ssh-connection", "ssh-ed25519", pk, pkn);

    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = sd));
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = rq));

    const embed_word sid_field = 4u + EMBED_SIZEOF(sid);
    TEST_ASSERT_EQUAL_size_t(rq.pos + sid_field, sd.pos);
    for (embed_word k = 0; k < rq.pos; k++)
    {
        TEST_ASSERT_EQUAL_HEX8(signed_data[sid_field + k], request[k]);
    }
}

static void test_sec7_long_session_identifier_is_carried_whole(void)
{
    embed_u8 pk[32];
    const embed_word pkn = blob_of(pk, "ssh-ed25519", 11);
    embed_u8 sid[64];
    for (embed_word k = 0; k < EMBED_SIZEOF(sid); k++)
    {
        sid[k] = (embed_u8)k;
    }

    embed_u8 buf[256];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = buf, .cap = EMBED_SIZEOF(buf));
    auth_write_publickey_request(&w, sid, EMBED_SIZEOF(sid), "u", "ssh-connection", "ssh-ed25519", pk, pkn);
    TEST_ASSERT_TRUE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
    TEST_ASSERT_EQUAL_UINT32(64u, rd_u32(buf));
    TEST_ASSERT_EQUAL_HEX8(63u, buf[4 + 63]);
}

static void test_sec7_undersized_span_is_reported(void)
{
    embed_u8 pk[32];
    const embed_word pkn = blob_of(pk, "ssh-ed25519", 11);
    embed_u8 buf[16];
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = buf, .cap = EMBED_SIZEOF(buf));
    auth_write_publickey_request(&w, EMBED_NULL, 0, "user", "ssh-connection", "ssh-ed25519", pk, pkn);
    TEST_ASSERT_FALSE(EMBED_CALL(spat.ok, SpatiumCfg, .span = w));
}

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE

static void test_sec5_message_numbers(void)
{
    TEST_ASSERT_EQUAL_UINT32(60u, (embed_u32)SSH_MSG_USERAUTH_INFO_REQUEST);
    TEST_ASSERT_EQUAL_UINT32(61u, (embed_u32)SSH_MSG_USERAUTH_INFO_RESPONSE);
}

static void test_sec3_2_request_field_order(void)
{
    embed_u8 out[128];
    const embed_word n = arm("root", out, EMBED_SIZEOF(out));

    embed_word o = 0;
    TEST_ASSERT_EQUAL(SSH_MSG_USERAUTH_INFO_REQUEST, out[o]);
    o += 1;
    TEST_ASSERT_EQUAL_UINT32(0u, rd_u32(out + o)); // name
    o += 4;
    TEST_ASSERT_EQUAL_UINT32(0u, rd_u32(out + o)); // instruction
    o += 4;
    TEST_ASSERT_EQUAL_UINT32(0u, rd_u32(out + o)); // language tag
    o += 4;
    TEST_ASSERT_EQUAL_UINT32(1u, rd_u32(out + o)); // num-prompts: this end asks one
    o += 4;
    const embed_u32 prompt_len = rd_u32(out + o);
    TEST_ASSERT_GREATER_THAN_UINT32(0u, prompt_len);
    o += 4 + prompt_len;
    // "boolean echo[n]" - the client does not echo a password prompt.
    TEST_ASSERT_EQUAL_UINT8(0u, out[o]);
    o += 1;
    TEST_ASSERT_EQUAL_size_t(o, n);
}

static void test_sec3_4_the_one_response_reaches_the_verifier(void)
{
    embed_u8 out[128];
    (void)arm("alice", out, EMBED_SIZEOF(out));

    const char *r[] = {"hunter2"};
    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 1, r);

    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(1, s_calls);
    TEST_ASSERT_EQUAL_STRING("alice", s_seen_user); // the module keeps the user across the round trip
    TEST_ASSERT_EQUAL_STRING("hunter2", s_seen_pass);
    TEST_ASSERT_EQUAL(SSH_MSG_USERAUTH_SUCCESS, out[0]);
}

static void test_sec3_4_rejected_response_fails(void)
{
    embed_u8 out[128];
    (void)arm("alice", out, EMBED_SIZEOF(out));
    s_answer = EMBED_FALSE;

    const char *r[] = {"wrong"};
    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 1, r);

    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL(SSH_MSG_USERAUTH_FAILURE, out[0]);
}

static void test_sec3_4_zero_responses_against_one_prompt_fails(void)
{
    embed_u8 out[128];
    (void)arm("alice", out, EMBED_SIZEOF(out));

    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 0, EMBED_NULL);

    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL(SSH_MSG_USERAUTH_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0, s_calls); // the verifier did not run
}

static void test_sec3_4_two_responses_against_one_prompt_fails(void)
{
    embed_u8 out[128];
    (void)arm("alice", out, EMBED_SIZEOF(out));

    const char *r[] = {"a", "b"};
    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 2, r);

    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL(SSH_MSG_USERAUTH_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0, s_calls);
}

static void test_sec3_4_count_past_the_packet_fails(void)
{
    embed_u8 out[128];
    (void)arm("alice", out, EMBED_SIZEOF(out));

    embed_u8 pkt[16];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_USERAUTH_INFO_RESPONSE;
    n = put_u32(pkt, n, 1);
    n = put_u32(pkt, n, 0xFFFFu); // a string longer than anything that follows

    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_info_response(0, pkt, n, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL(SSH_MSG_USERAUTH_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0, s_calls);
}

// RFC 4252 sec 5: a new request at any time abandons the attempt before it. The response to the old prompt then gives
// no authentication, for a new request of the same user and for one of another user.
static void test_sec5_a_new_request_abandons_the_prompt(void)
{
    static const char *const USERS[2] = {"alice", "bob"};
    const char *r[] = {"hunter2"};
    embed_u8 pkt[64];
    embed_u8 req[128];
    embed_u8 out[128];
    const embed_word pn = build_info_response(pkt, 1, r);
    for (embed_word k = 0u; k < 2u; k++)
    {
        embed_word olen = 0;
        auth_reset(0);
        (void)arm("alice", out, EMBED_SIZEOF(out));
        req[0] = SSH_MSG_USERAUTH_REQUEST;
        // Explicit cast narrows the length of a short name
        embed_word n = put_str(req, 1u, USERS[k], (embed_u32)strlen_of(USERS[k]));
        n = put_str(req, n, "ssh-connection", 14);
        n = put_str(req, n, "none", 4);
        TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, req, n, out, &olen, EMBED_SIZEOF(out)));
        TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
        TEST_ASSERT_EQUAL_INT(-1, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
        TEST_ASSERT_FALSE(ssh_sess[0].authed);
        TEST_ASSERT_EQUAL_INT(0, s_calls);
    }
}

// RFC 4256 sec 3.1: without a verifier, the server gives no prompt, and the method fails. A prompt that does not fit
// the reply fails too.
static void test_sec3_1_no_prompt_without_a_verifier_or_room(void)
{
    embed_u8 req[128];
    embed_u8 out[128];
    embed_word olen = 0;
    const embed_word n = build_kbdint_request(req, "alice", "");
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_request(0, req, n, out, &olen, 8u));
    auth_reset(0);
    auth_set_password_cb(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, req, n, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
}

// A response with no count is not valid. A response that arrives after the application removed its verifier fails.
static void test_sec3_4_a_response_with_no_count_or_no_verifier_fails(void)
{
    const char *r[] = {"hunter2"};
    embed_u8 pkt[64];
    embed_u8 out[128];
    embed_word olen = 0;
    const embed_word pn = build_info_response(pkt, 1, r);
    (void)arm("alice", out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_info_response(0, pkt, 3u, out, &olen, EMBED_SIZEOF(out)));
    (void)arm("alice", out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_info_response(0, pkt, 0u, out, &olen, EMBED_SIZEOF(out)));
    (void)arm("alice", out, EMBED_SIZEOF(out));
    auth_set_password_cb(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(0, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0, s_calls);
}

static void test_sec3_4_response_without_a_prompt_is_refused(void)
{
    const char *r[] = {"hunter2"};
    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 1, r);

    embed_u8 out[64];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(0, s_calls);
}

static void test_sec3_4_the_exchange_is_single_use(void)
{
    embed_u8 out[128];
    (void)arm("alice", out, EMBED_SIZEOF(out));

    const char *r[] = {"hunter2"};
    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 1, r);

    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_info_response(0, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(1, s_calls);
}

static void test_sec3_4_wrong_message_number_is_refused(void)
{
    embed_u8 out[128];
    (void)arm("alice", out, EMBED_SIZEOF(out));

    embed_u8 pkt[16];
    embed_word n = 0;
    pkt[n++] = SSH_MSG_USERAUTH_REQUEST; // 50, not 61
    n = put_u32(pkt, n, 1);

    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_info_response(0, pkt, n, out, &olen, EMBED_SIZEOF(out)));
}

static void test_slot_past_the_pool_is_refused(void)
{
    const char *r[] = {"x"};
    embed_u8 pkt[32];
    const embed_word pn = build_info_response(pkt, 1, r);
    embed_u8 out[32];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_info_response(MAX_SSH_CONNS, pkt, pn, out, &olen, EMBED_SIZEOF(out)));
}

#endif

static const char *user_of(embed_u8 slot)
{
    SshAuthV.slot = slot;
    SshAuth.user_of(protocore_ssh_auth_span());
    return SshAuthV.userauth.user;
}

// RFC 4252 sec 5: each request names a user. The connection has that name until its reset. A connection with no
// request, and a connection past the pool, have none.
static void test_sec5_the_connection_has_the_user_of_its_request(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    auth_reset(0);
    TEST_ASSERT_NULL(user_of(0));
    clock_past_cooldown();
    const embed_word n = build_pw_change(p, "oldpass", "newpass");
    (void)auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_STRING("root", user_of(0));
    TEST_ASSERT_NULL(user_of(MAX_SSH_CONNS));
    auth_reset(0);
    TEST_ASSERT_NULL(user_of(0));
}

// The session id of the publickey cases. The exchange hash of a first key exchange is this long (RFC 4253 sec 7.2).
static embed_u8 s_sid[EMBED_SIZEOF(AUTH_SESSION_ID)];
static embed_u32 s_key_calls;
static embed_bool s_key_answer;

static embed_bool key_cb(const char *user, const embed_u8 *blob, embed_word blob_len)
{
    (void)user;
    (void)blob;
    (void)blob_len;
    s_key_calls++;
    return s_key_answer;
}

// Install the key callback @p cb, which answers @p answer. Give connection 0 the session id of the vectors, or no
// session id where @p with_sid is false.
static void pubkey_arm(SshPubkeyCb cb, embed_bool answer, embed_bool with_sid)
{
    SshAuthV.cbs.pubkey_cb = cb;
    SshAuth.set_pubkey_cb(protocore_ssh_auth_span());
    s_key_calls = 0;
    s_key_answer = answer;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_sid, .src = AUTH_SESSION_ID, .bytes = EMBED_SIZEOF(AUTH_SESSION_ID));
    ssh_sess[0].session_id = s_sid;
    ssh_sess[0].session_id_len = (embed_u8)EMBED_SIZEOF(AUTH_SESSION_ID);
    ssh_sess[0].have_session_id = with_sid;
}

static void pubkey_disarm(void)
{
    SshAuthV.cbs.pubkey_cb = EMBED_NULL;
    SshAuth.set_pubkey_cb(protocore_ssh_auth_span());
    ssh_sess[0].have_session_id = EMBED_FALSE;
}

// RFC 4252 sec 7: a request with FALSE and no signature asks if the key is good. The server answers PK_OK with the
// algorithm name and the blob of the request.
static void test_sec7_a_probe_for_an_accepted_key_draws_pk_ok(void)
{
    pubkey_arm(key_cb, EMBED_TRUE, EMBED_TRUE);
    embed_u8 out[128];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(0,
                          auth_handle_request(0, AUTH_PROBE, EMBED_SIZEOF(AUTH_PROBE), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT32(1u, s_key_calls);
    TEST_ASSERT_EQUAL_size_t(1u + 4u + 11u + 4u + EMBED_SIZEOF(AUTH_PUBKEY_BLOB), olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_PK_OK, out[0]);
    TEST_ASSERT_EQUAL_UINT32(11u, rd_u32(out + 1));
    TEST_ASSERT_EQUAL_MEMORY("ssh-ed25519", out + 5, 11u);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_SIZEOF(AUTH_PUBKEY_BLOB), rd_u32(out + 16));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(AUTH_PUBKEY_BLOB, out + 20, EMBED_SIZEOF(AUTH_PUBKEY_BLOB));
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_request(0, AUTH_PROBE, EMBED_SIZEOF(AUTH_PROBE), out, &olen, 20u));
    pubkey_disarm();
}

// RFC 4252 sec 7: a key that the owner refuses, or a server with no key check, draws a FAILURE to the probe.
static void test_sec7_a_probe_for_a_refused_key_draws_failure(void)
{
    embed_u8 out[128];
    embed_word olen = 0;
    pubkey_arm(key_cb, EMBED_FALSE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0,
                          auth_handle_request(0, AUTH_PROBE, EMBED_SIZEOF(AUTH_PROBE), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(1u, s_key_calls);
    pubkey_arm(EMBED_NULL, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0,
                          auth_handle_request(0, AUTH_PROBE, EMBED_SIZEOF(AUTH_PROBE), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    pubkey_disarm();
}

// RFC 4252 sec 7: the server rejects an algorithm that it does not support, and a key that is not valid. It does not
// ask the application about either.
static void test_sec7_a_probe_with_an_unknown_algorithm_or_a_damaged_key_fails(void)
{
    static embed_u8 probe[EMBED_SIZEOF(AUTH_PROBE)];
    static const char NAME[] = "ssh-ed25519";
    embed_u8 out[128];
    embed_word olen = 0;
    embed_word name_at[2] = {0u, 0u};
    embed_word found = 0u;
    for (embed_word k = 0u; k + EMBED_SIZEOF(NAME) - 1u <= EMBED_SIZEOF(AUTH_PROBE) && found < 2u; k++)
    {
        if (EMBED_CALL(memor.cmp, MemoriaCfg, .src = AUTH_PROBE + k, .other = NAME, .bytes = EMBED_SIZEOF(NAME) - 1u) ==
            0)
        {
            name_at[found] = k;
            found++;
        }
    }
    TEST_ASSERT_EQUAL_size_t_MESSAGE(2u, found, "the request names the algorithm, and the key names its type");
    pubkey_arm(key_cb, EMBED_TRUE, EMBED_TRUE);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = probe, .src = AUTH_PROBE, .bytes = EMBED_SIZEOF(AUTH_PROBE));
    probe[name_at[0]] = 'x';
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, probe, EMBED_SIZEOF(probe), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = probe, .src = AUTH_PROBE, .bytes = EMBED_SIZEOF(AUTH_PROBE));
    probe[name_at[1] + EMBED_SIZEOF(NAME) - 1u + 3u]--; // the length of the key octets is one less than their count
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, probe, EMBED_SIZEOF(probe), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_UINT32(0u, s_key_calls);
    pubkey_disarm();
}

// RFC 4252 sec 7: the signature covers string(session identifier) and the request. A good signature under an accepted
// key is a SUCCESS (sec 5.1).
static void test_sec7_a_good_signature_draws_success(void)
{
    pubkey_arm(key_cb, EMBED_TRUE, EMBED_TRUE);
    embed_u8 out[128];
    embed_word olen = 0;
    TEST_ASSERT_EQUAL_INT(
        0, auth_handle_request(0, AUTH_SIGNED, EMBED_SIZEOF(AUTH_SIGNED), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_size_t(1u, olen);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_SUCCESS, out[0]);
    pubkey_disarm();
}

// RFC 4252 sec 7: a signature with one changed bit, a signature under another session id and a signature with no
// session id each draw a FAILURE.
static void test_sec7_a_signature_that_does_not_verify_draws_failure(void)
{
    static embed_u8 changed[EMBED_SIZEOF(AUTH_SIGNED)];
    embed_u8 out[128];
    embed_word olen = 0;
    pubkey_arm(key_cb, EMBED_TRUE, EMBED_TRUE);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = changed, .src = AUTH_SIGNED, .bytes = EMBED_SIZEOF(AUTH_SIGNED));
    changed[EMBED_SIZEOF(AUTH_SIGNED) - 1u] ^= 0x01u;
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, changed, EMBED_SIZEOF(changed), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);

    s_sid[0] ^= 0x01u;
    TEST_ASSERT_EQUAL_INT(
        0, auth_handle_request(0, AUTH_SIGNED, EMBED_SIZEOF(AUTH_SIGNED), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);

    pubkey_arm(key_cb, EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(
        0, auth_handle_request(0, AUTH_SIGNED, EMBED_SIZEOF(AUTH_SIGNED), out, &olen, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    pubkey_disarm();
}

// The largest single cell that the plaintext cellblock can still give, found by a bisection. Each cell of the
// bisection goes back at once.
static embed_word plain_room(void)
{
    embed_word lo = 0;
    embed_word hi = protocore_plain_guard()->buf_available();
    while (lo < hi)
    {
        const embed_word mid = lo + (hi - lo + 1u) / 2u;
        void *const p = protocore_plain_guard()->temporary_buf_alloc(mid, protocore_plain_owner());
        protocore_plain_guard()->buf_release(p, protocore_plain_owner());
        if (p != EMBED_NULL)
        {
            lo = mid;
        }
        else
        {
            hi = mid - 1u;
        }
    }
    return lo;
}

// The plaintext cellblock has room for one packet. The signed data is the session id and one packet, and it does
// not fit. The signature fails closed, with a FAILURE.
static void test_sec7_a_full_pool_fails_the_signature_closed(void)
{
    pubkey_arm(key_cb, EMBED_TRUE, EMBED_TRUE);
    embed_u8 out[128];
    embed_word olen = 0;
    void *const hog =
        protocore_plain_guard()->temporary_buf_alloc(plain_room() - SSH_PKT_BUF_SIZE, protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const int rc = auth_handle_request(0, AUTH_SIGNED, EMBED_SIZEOF(AUTH_SIGNED), out, &olen, EMBED_SIZEOF(out));
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_EQUAL_INT(0, rc);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    pubkey_disarm();
}

// The octets that a signature covers have the session id and the request in front of them. A request with more octets
// than one packet of this end does not fit their cell, and it gets a FAILURE.
static void test_sec7_a_request_longer_than_the_signed_data_fails(void)
{
    static embed_u8 request[SSH_PKT_BUF_SIZE + 512u];
    static embed_u8 blob[SSH_PKT_BUF_SIZE];
    char octets[64] = {0};
    const embed_word type = put_cstr(blob, 0u, "ssh-ed25519");
    (void)put_str(blob, type, octets, 32u);
    embed_word len = build_req_head(request, "root", "ssh-connection", "publickey");
    request[len++] = 1u; // boolean TRUE: the request has a signature
    len = put_cstr(request, len, "ssh-ed25519");
    len = put_str(request, len, (const char *)blob, (embed_u32)EMBED_SIZEOF(blob));
    len = put_sig_blob(request, len, "ssh-ed25519", octets, EMBED_SIZEOF(octets));
    embed_u8 out[128];
    embed_word out_len = 0u;
    pubkey_arm(key_cb, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, request, len, out, &out_len, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    pubkey_disarm();
}

static embed_bool auth_is_complete(void);

// RFC 4252 sec 8: the cooldown is the time between two changes. The first change after a boot has none before it. Thus
// the server starts it at once. This case runs first, before a case that starts a change.
static void test_sec8_the_first_change_after_a_boot_has_no_cooldown(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    s_clock = 5u;
    set_millis(s_clock);
    Clock.millis(Clock.internal);
    auth_set_password_change_cb(change_cb);
    s_change_seen = EMBED_FALSE;
    (void)auth_handle_request(0, p, build_pw_change(p, "oldpass", "newpass"), out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE_MESSAGE(s_change_seen, "the server refused the first change after a boot");
    auth_reset(0);
    s_change_seen = EMBED_FALSE;
    (void)auth_handle_request(0, p, build_pw_change(p, "oldpass", "newpass"), out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_FALSE_MESSAGE(s_change_seen, "the second change started inside the cooldown");
    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

// Start a password change on connection 0 (RFC 4252 sec 8), and report @p outcome for it. Then send the reply that the
// change deferred.
static void change_then_reply(embed_bool outcome)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    auth_reset(0);
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();
    (void)auth_handle_request(0, p, build_pw_change(p, "oldpass", "newpass"), out, &out_len, EMBED_SIZEOF(out));
    auth_pw_change_report(0, outcome);
    SshAuthV.slot = 0;
    SshAuth.passwd_change_reply(protocore_ssh_auth_span());
}

// RFC 4252 sec 8: the reply to a change waits for the application. A change that succeeds ends authentication with
// SUCCESS, and one that fails draws FAILURE. The reply takes the outcome, and a second reply finds none.
static void test_sec8_the_deferred_reply_carries_the_outcome(void)
{
    change_then_reply(EMBED_TRUE);
    TEST_ASSERT_TRUE(auth_is_complete());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));
    setUp();
    change_then_reply(EMBED_FALSE);
    TEST_ASSERT_FALSE(auth_is_complete());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));
    SshAuth.passwd_change_reply(protocore_ssh_auth_span());
    TEST_ASSERT_FALSE(auth_is_complete());
    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

// RFC 4252 sec 8: each change gets one answer. With no memory for the answer, the outcome waits, and the session stays
// closed. The next pass that has the memory sends the answer.
static void test_sec8_the_outcome_waits_for_the_memory_of_its_reply(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    auth_reset(0);
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();
    (void)auth_handle_request(0, p, build_pw_change(p, "oldpass", "newpass"), out, &out_len, EMBED_SIZEOF(out));
    auth_pw_change_report(0, EMBED_TRUE);
    void *const hog = protocore_plain_guard()->temporary_buf_alloc(plain_room(), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    SshAuthV.slot = 0;
    SshAuth.passwd_change_reply(protocore_ssh_auth_span());
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_FALSE_MESSAGE(auth_is_complete(), "the session is open, and the client got no answer");
    SshAuthV.slot = 0;
    SshAuth.passwd_change_reply(protocore_ssh_auth_span());
    TEST_ASSERT_TRUE_MESSAGE(auth_is_complete(), "the outcome of the change is lost");
    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

// RFC 4252 sec 5.1: after SUCCESS the server sends no more replies. A change that waits when another method ends
// authentication gets no reply, and the module drops its outcome.
static void test_sec5_1_a_change_after_success_gets_no_reply(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();
    (void)auth_handle_request(0, p, build_pw_change(p, "oldpass", "newpass"), out, &out_len, EMBED_SIZEOF(out));
    auth_pw_change_report(0, EMBED_TRUE);
    PhaseMachineV.auth_done_args.i = 0;
    PhaseMachine.auth_done(protocore_ssh_auth_span());
    SshAuthV.slot = 0;
    SshAuth.passwd_change_reply(protocore_ssh_auth_span());
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0));
    auth_set_password_change_cb(EMBED_NULL);
    auth_reset(0);
}

// Move connection 0 past its key exchange and its service request (RFC 4253 sec 7 and sec 10). Authentication is next.
static void run_to_auth(void)
{
    PhaseMachineV.ident_done_args.i = 0;
    PhaseMachine.ident_done(protocore_ssh_auth_span());
    PhaseMachineV.kexinit_done_args.i = 0;
    PhaseMachine.kexinit_done(protocore_ssh_auth_span());
    PhaseMachineV.kex_done_args.i = 0;
    PhaseMachine.kex_done(protocore_ssh_auth_span());
    ssh_sess[0].kex_active = EMBED_FALSE; // both NEWKEYS crossed (RFC 4253 sec 7.3)
    PhaseMachineV.newkeys_done_args.i = 0;
    PhaseMachine.newkeys_done(protocore_ssh_auth_span());
    PhaseMachineV.service_done_args.i = 0;
    PhaseMachine.service_done(protocore_ssh_auth_span());
}

static embed_bool auth_is_complete(void)
{
    PhaseMachineV.auth_complete_args.i = 0;
    PhaseMachine.auth_complete(protocore_ssh_auth_span());
    return PhaseMachineV.ok;
}

// Route one message of number @p msg_type through the dispatch of connection 0, and give the result.
static int auth_dispatch(embed_u8 msg_type, const embed_u8 *payload, embed_word len)
{
    SshAuthV.slot = 0;
    SshAuthV.msg_type = msg_type;
    SshAuthV.msg.payload = payload;
    SshAuthV.msg.len = len;
    SshAuth.dispatch(protocore_ssh_auth_span());
    return SshAuthV.i32;
}

// A USERAUTH_REQUEST of the "none" method for "alice" (RFC 4252 sec 5.2), in @p p. The result is its length.
static embed_word none_request(embed_u8 *p)
{
    embed_word n = 0;
    p[n] = SSH_MSG_USERAUTH_REQUEST;
    n++;
    n = put_str(p, n, "alice", 5);
    n = put_str(p, n, "ssh-connection", 14);
    return put_str(p, n, "none", 4);
}

static int s_verifies;

// The verifier of the application. It accepts one pair.
static embed_bool one_pair_cb(const char *user, const char *password)
{
    s_verifies++;
    return (embed_bool)(EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = user, .other = "alice", .cap = SSH_AUTH_USER_MAX,
                                   .ci = EMBED_FALSE) &&
                        EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = password, .other = "correct",
                                   .cap = SSH_AUTH_PASS_MAX, .ci = EMBED_FALSE));
}

// One attempt of the password method on connection 0 (RFC 4252 sec 8). The result is the message number of the answer.
static embed_u8 password_attempt(const char *user, const char *password)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    embed_word n = build_req_head(p, user, "ssh-connection", "password");
    p[n] = 0u; // boolean FALSE: not a change
    n++;
    n = put_cstr(p, n, password);
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out)));
    TEST_ASSERT_GREATER_THAN_size_t(0u, out_len);
    return out[0];
}

// RFC 4252 sec 8: the server accepts the password that the verifier accepts, and no other. Without a verifier, each
// password fails.
static void test_sec8_only_the_right_password_opens_the_session(void)
{
    run_to_auth();
    auth_set_password_cb(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, password_attempt("alice", "correct"));
    s_verifies = 0;
    auth_set_password_cb(one_pair_cb);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, password_attempt("alice", "wrong"));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, password_attempt("alice", ""));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, password_attempt("mallory", "correct"));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, password_attempt("alice", "correct1"));
    TEST_ASSERT_FALSE_MESSAGE(auth_is_complete(), "a wrong password opened the session");
    TEST_ASSERT_EQUAL_INT(4, s_verifies);
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_SUCCESS, password_attempt("alice", "correct"));
    TEST_ASSERT_TRUE(auth_is_complete());
    auth_set_password_cb(EMBED_NULL);
}

// RFC 4252 sec 5: a request with another user name flushes the state of the first one. The outcome of a password change
// for the first user then opens no session for the second one.
static void test_sec5_another_user_name_flushes_the_state(void)
{
    embed_u8 p[256];
    embed_u8 out[256];
    embed_word out_len = 0;
    run_to_auth();
    auth_set_password_cb(one_pair_cb);
    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();
    (void)auth_handle_request(0, p, build_pw_change(p, "oldpass", "newpass"), out, &out_len, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT8(SSH_MSG_USERAUTH_FAILURE, password_attempt("mallory", "any"));
    auth_pw_change_report(0, EMBED_TRUE);
    SshAuthV.slot = 0;
    SshAuth.passwd_change_reply(protocore_ssh_auth_span());
    TEST_ASSERT_FALSE_MESSAGE(auth_is_complete(), "the change of one user opened the session of another");
    auth_set_password_change_cb(EMBED_NULL);
}

// RFC 4252 sec 7: a publickey request that ends inside a field is not valid.
static void test_sec7_a_cut_publickey_request_fails(void)
{
    embed_u8 p[256];
    embed_u8 inner[64];
    SshAuthReq req;
    embed_word n = build_req_head(p, "alice", "ssh-connection", "publickey");
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, auth_parse_request(p, n, &req), "no signature flag");
    p[n] = 1u;
    n++;
    n = put_cstr(p, n, "ssh-ed25519");
    n = put_cstr(p, n, "blob");
    const embed_word inner_len = put_cstr(inner, 0, "ssh-ed25519");
    n = put_str(p, n, (const char *)inner, (embed_u32)inner_len); // Explicit cast: the length is less than 64
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, auth_parse_request(p, n, &req), "a signature with no octets of the signature");
}

// A password past SSH_AUTH_PASS_MAX is not valid, and the request keeps none of it.
static void test_sec8_a_password_past_its_bound_fails(void)
{
    embed_u8 p[SSH_AUTH_PASS_MAX + 128u];
    static char longest[SSH_AUTH_PASS_MAX + 2u];
    SshAuthReq req;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = longest, .val = 'p', .bytes = EMBED_SIZEOF(longest) - 1u);
    embed_word n = build_req_head(p, "alice", "ssh-connection", "password");
    p[n] = 0u;
    n++;
    n = put_cstr(p, n, longest);
    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, n, &req));
    TEST_ASSERT_EQUAL_HEX8(0u, req.password[0]);
}

// An index past the pool changes nothing. A request can have octets after its fields, up to the payload of 32768 octets
// of RFC 4253 sec 6.1.
static void test_an_index_past_the_pool_fails_and_a_long_request_does_not(void)
{
    static embed_u8 p[SSH_RFC_MAX_PAYLOAD];
    embed_u8 out[128];
    embed_word out_len = 0;
    const embed_word n = none_request(p);
    TEST_ASSERT_EQUAL_INT(-1, auth_handle_request(MAX_SSH_CONNS, p, n, out, &out_len, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, p, EMBED_SIZEOF(p), out, &out_len, EMBED_SIZEOF(out)));
    TEST_ASSERT_EQUAL_HEX8(SSH_MSG_USERAUTH_FAILURE, out[0]);
    TEST_ASSERT_EQUAL_INT(0, auth_handle_request(0, p, n, out, &out_len, EMBED_SIZEOF(out)));
    SshAuthV.slot = MAX_SSH_CONNS;
    SshAuthV.ok = EMBED_TRUE;
    SshAuth.timed_out(protocore_ssh_auth_span());
    TEST_ASSERT_FALSE(SshAuthV.ok);
    TEST_ASSERT_EQUAL_INT(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(MAX_SSH_CONNS));
    SshAuthV.slot = MAX_SSH_CONNS;
    SshAuth.pw_change_clear(protocore_ssh_auth_span());
}

// With no memory for a reply, the dispatch fails, and the caller ends the connection. A request that starts a change
// gets no reply yet, and it does not count as a failure.
static void test_dispatch_needs_memory_and_a_change_has_no_reply_yet(void)
{
    embed_u8 p[256];
    run_to_auth();
    const embed_word n = none_request(p);
    void *const hog = protocore_plain_guard()->temporary_buf_alloc(plain_room(), protocore_plain_owner());
    TEST_ASSERT_NOT_NULL(hog);
    const int outcome = auth_dispatch(SSH_MSG_USERAUTH_REQUEST, p, n);
    protocore_plain_guard()->buf_release(hog, protocore_plain_owner());
    TEST_ASSERT_EQUAL_INT(-1, outcome);

    auth_set_password_change_cb(change_cb);
    clock_past_cooldown();
    s_change_seen = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(0, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, p, build_pw_change(p, "oldpass", "newpass")));
    TEST_ASSERT_TRUE(s_change_seen);
    TEST_ASSERT_FALSE(auth_is_complete());
    TEST_ASSERT_EQUAL_INT_MESSAGE(PROTOCORE_SSH_PW_CHANGE_NONE, protocore_ssh_auth_pw_change_take(0),
                                  "a change that still runs has an outcome");
    auth_set_password_change_cb(EMBED_NULL);
}

// RFC 4252 sec 5: the server disconnects when it does not offer the service of the request.
static void test_sec5_a_service_that_the_server_does_not_offer_fails(void)
{
    embed_u8 p[128];
    SshAuthReq req;
    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, build_req_head(p, "alice", "ssh-userauth", "none"), &req));
    TEST_ASSERT_EQUAL_INT(-1, auth_parse_request(p, build_req_head(p, "alice", "SSH-connection", "none"), &req));
}

// RFC 4252 sec 4: the server bounds the failed attempts of a connection. The "none" method fails (sec 5.2), and the
// attempt at SSH_MAX_AUTH_ATTEMPTS ends the connection.
static void test_dispatch_sec4_too_many_failures_end_the_connection(void)
{
    run_to_auth();
    embed_u8 req[64];
    const embed_word n = none_request(req);
    for (embed_u32 k = 1u; k < SSH_MAX_AUTH_ATTEMPTS; k++)
    {
        TEST_ASSERT_EQUAL_INT(0, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, req, n));
    }
    TEST_ASSERT_EQUAL_INT(-1, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, req, n));
    TEST_ASSERT_FALSE(auth_is_complete());
}

// RFC 4252 sec 5.1: the server ignores a request that arrives after SUCCESS, with no reply. It is not an error.
static void test_dispatch_sec5_1_a_request_after_success_is_ignored(void)
{
    run_to_auth();
    PhaseMachineV.auth_done_args.i = 0;
    PhaseMachine.auth_done(protocore_ssh_auth_span());
    embed_u8 req[64];
    TEST_ASSERT_EQUAL_INT(0, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, req, none_request(req)));
    TEST_ASSERT_TRUE(auth_is_complete());
}

// RFC 4252 sec 5: a request before the service request, or a request that ends inside a field, ends the connection.
static void test_dispatch_sec5_a_request_out_of_place_or_cut_fails(void)
{
    embed_u8 req[64];
    const embed_word n = none_request(req);
    TEST_ASSERT_EQUAL_INT(-1, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, req, n));
    run_to_auth();
    TEST_ASSERT_EQUAL_INT(-1, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, req, 7u));
}

// RFC 4252 sec 6: a message of the connection protocol (80 and up) before the end of authentication ends the
// connection. RFC 4253 sec 11.4: a message number that the server does not know draws SSH_MSG_UNIMPLEMENTED, and the
// connection stays up. A connection past the pool fails.
static void test_dispatch_sec6_and_sec11_4_route_other_numbers(void)
{
    run_to_auth();
    static const embed_u8 GLOBAL[] = {SSH_MSG_GLOBAL_REQUEST, 0, 0, 0, 0, 0};
    TEST_ASSERT_EQUAL_INT(-1, auth_dispatch(SSH_MSG_GLOBAL_REQUEST, GLOBAL, EMBED_SIZEOF(GLOBAL)));
    static const embed_u8 UNKNOWN[] = {79u};
    TEST_ASSERT_EQUAL_INT(0, auth_dispatch(79u, UNKNOWN, EMBED_SIZEOF(UNKNOWN)));
    SshAuthV.slot = MAX_SSH_CONNS;
    SshAuth.dispatch(protocore_ssh_auth_span());
    TEST_ASSERT_EQUAL_INT(-1, SshAuthV.i32);
}

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
// RFC 4256 sec 3.4: the response of the client reaches the verifier through the dispatch. A good response ends
// authentication. A later response is one of the requests that RFC 4252 sec 5.1 ignores.
static void test_dispatch_rfc4256_s3_4_a_response_ends_authentication(void)
{
    run_to_auth();
    embed_u8 req[128];
    TEST_ASSERT_EQUAL_INT(0, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, req, build_kbdint_request(req, "alice", "")));
    const char *r[] = {"hunter2"};
    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 1, r);
    TEST_ASSERT_EQUAL_INT(0, auth_dispatch(SSH_MSG_USERAUTH_INFO_RESPONSE, pkt, pn));
    TEST_ASSERT_EQUAL_INT(1, s_calls);
    TEST_ASSERT_TRUE(auth_is_complete());
    TEST_ASSERT_EQUAL_INT(0, auth_dispatch(SSH_MSG_USERAUTH_INFO_RESPONSE, pkt, pn));
    TEST_ASSERT_EQUAL_INT(1, s_calls);
}

// RFC 4256 sec 3.4 and RFC 4252 sec 4: each wrong response counts as a failure. The response at SSH_MAX_AUTH_ATTEMPTS
// ends the connection. A response before the service request, or with no prompt out, ends it too.
static void test_dispatch_rfc4256_s3_4_failed_or_out_of_place_responses_end_it(void)
{
    const char *r[] = {"wrong"};
    embed_u8 pkt[64];
    const embed_word pn = build_info_response(pkt, 1, r);
    TEST_ASSERT_EQUAL_INT(-1, auth_dispatch(SSH_MSG_USERAUTH_INFO_RESPONSE, pkt, pn));
    run_to_auth();
    TEST_ASSERT_EQUAL_INT(-1, auth_dispatch(SSH_MSG_USERAUTH_INFO_RESPONSE, pkt, pn));
    s_answer = EMBED_FALSE;
    embed_u8 req[128];
    const embed_word rn = build_kbdint_request(req, "alice", "");
    int rc = 0;
    embed_u32 tries = 0u;
    while (rc == 0 && tries < 2u * SSH_MAX_AUTH_ATTEMPTS)
    {
        TEST_ASSERT_EQUAL_INT(0, auth_dispatch(SSH_MSG_USERAUTH_REQUEST, req, rn));
        rc = auth_dispatch(SSH_MSG_USERAUTH_INFO_RESPONSE, pkt, pn);
        tries++;
    }
    TEST_ASSERT_EQUAL_INT(-1, rc);
    TEST_ASSERT_EQUAL_UINT32(SSH_MAX_AUTH_ATTEMPTS, tries);
    TEST_ASSERT_FALSE(auth_is_complete());
}
#endif

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sec8_the_first_change_after_a_boot_has_no_cooldown);
    RUN_TEST(test_sec5_common_fields_are_parsed);
    RUN_TEST(test_sec5_wrong_message_number_is_refused);
    RUN_TEST(test_sec5_truncation_at_each_field_is_refused);
    RUN_TEST(test_sec5_empty_payload_is_refused);
    RUN_TEST(test_sec5_overlong_user_name_is_refused);
    RUN_TEST(test_sec5_length_header_beyond_payload_is_refused);
    RUN_TEST(test_sec5_2_none_carries_no_method_fields);
    RUN_TEST(test_sec8_password_request_is_parsed);
    RUN_TEST(test_sec8_password_change_carries_both_passwords);
    RUN_TEST(test_sec8_change_without_new_password_is_refused);
    RUN_TEST(test_sec8_password_method_without_fields_is_refused);
    RUN_TEST(test_sec8_empty_password_parses);
    RUN_TEST(test_sec7_query_form_has_no_signature);
    RUN_TEST(test_sec7_signed_form_reports_signature_and_covered_prefix);
    RUN_TEST(test_sec6_6_signature_without_a_format_identifier_is_refused);
    RUN_TEST(test_sec7_signature_promised_but_absent_is_refused);
    RUN_TEST(test_sec7_missing_key_blob_is_refused);
    RUN_TEST(test_sec7_overlong_algorithm_name_is_refused);
    RUN_TEST(test_sec5_1_failure_has_type_namelist_and_partial_flag);
    RUN_TEST(test_sec5_1_partial_success_flag_is_carried);
    RUN_TEST(test_sec5_2_none_is_not_offered_in_the_continue_list);
    RUN_TEST(test_sec5_1_continue_list_is_a_well_formed_name_list);
    RUN_TEST(test_sec5_1_failure_into_an_undersized_buffer_is_refused);
    RUN_TEST(test_sec5_1_success_is_a_single_byte);
    RUN_TEST(test_sec5_1_success_needs_one_byte_of_room);
    RUN_TEST(test_reset_clears_any_pending_password_change);
    RUN_TEST(test_outcome_for_a_slot_with_no_change_in_flight_is_ignored);
    RUN_TEST(test_sec8_change_outcome_round_trip);
    RUN_TEST(test_sec8_change_refusal_round_trip);
    RUN_TEST(test_sec8_second_change_inside_the_cooldown_is_refused);
    RUN_TEST(test_sec8_change_while_one_is_in_flight_is_refused);
    RUN_TEST(test_sec5_the_outcome_of_an_abandoned_change_answers_nothing);
    RUN_TEST(test_sec8_change_without_a_callback_is_refused);
    RUN_TEST(test_out_of_range_slot_is_ignored);
    RUN_TEST(test_sec7_ed25519_name_with_its_own_blob);
    RUN_TEST(test_sec7_ecdsa_name_with_its_own_blob);
    RUN_TEST(test_sec7_both_rsa_names_take_an_ssh_rsa_blob);
    RUN_TEST(test_sec7_unsupported_algorithm_is_rejected);
    RUN_TEST(test_sec7_bare_ssh_rsa_signature_name_is_rejected);
    RUN_TEST(test_sec7_name_and_blob_must_agree);
    RUN_TEST(test_sec7_truncated_blob_is_rejected);
    RUN_TEST(test_sec7_wrong_type_length_is_rejected);
    RUN_TEST(test_sec7_null_arguments_are_rejected);
    RUN_TEST(test_sec7_signed_data_field_order);
    RUN_TEST(test_sec7_request_is_the_signed_data_without_the_session_id);
    RUN_TEST(test_sec7_long_session_identifier_is_carried_whole);
    RUN_TEST(test_sec7_undersized_span_is_reported);
    RUN_TEST(test_sec7_a_probe_for_an_accepted_key_draws_pk_ok);
    RUN_TEST(test_sec7_a_probe_for_a_refused_key_draws_failure);
    RUN_TEST(test_sec7_a_good_signature_draws_success);
    RUN_TEST(test_sec7_a_signature_that_does_not_verify_draws_failure);
    RUN_TEST(test_sec7_a_full_pool_fails_the_signature_closed);
    RUN_TEST(test_sec7_a_request_longer_than_the_signed_data_fails);
    RUN_TEST(test_sec8_the_deferred_reply_carries_the_outcome);
    RUN_TEST(test_sec8_the_outcome_waits_for_the_memory_of_its_reply);
    RUN_TEST(test_sec5_1_a_change_after_success_gets_no_reply);
    RUN_TEST(test_sec8_only_the_right_password_opens_the_session);
    RUN_TEST(test_sec5_another_user_name_flushes_the_state);
    RUN_TEST(test_sec7_a_cut_publickey_request_fails);
    RUN_TEST(test_sec7_a_probe_with_an_unknown_algorithm_or_a_damaged_key_fails);
    RUN_TEST(test_sec8_a_password_past_its_bound_fails);
    RUN_TEST(test_an_index_past_the_pool_fails_and_a_long_request_does_not);
    RUN_TEST(test_dispatch_needs_memory_and_a_change_has_no_reply_yet);
    RUN_TEST(test_sec5_a_service_that_the_server_does_not_offer_fails);
    RUN_TEST(test_dispatch_sec4_too_many_failures_end_the_connection);
    RUN_TEST(test_dispatch_sec5_1_a_request_after_success_is_ignored);
    RUN_TEST(test_dispatch_sec5_a_request_out_of_place_or_cut_fails);
    RUN_TEST(test_dispatch_sec6_and_sec11_4_route_other_numbers);
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    RUN_TEST(test_dispatch_rfc4256_s3_4_a_response_ends_authentication);
    RUN_TEST(test_dispatch_rfc4256_s3_4_failed_or_out_of_place_responses_end_it);
    RUN_TEST(test_sec5_message_numbers);
    RUN_TEST(test_sec3_2_request_field_order);
    RUN_TEST(test_sec3_4_the_one_response_reaches_the_verifier);
    RUN_TEST(test_sec3_4_rejected_response_fails);
    RUN_TEST(test_sec3_4_zero_responses_against_one_prompt_fails);
    RUN_TEST(test_sec3_4_two_responses_against_one_prompt_fails);
    RUN_TEST(test_sec3_4_count_past_the_packet_fails);
    RUN_TEST(test_sec5_a_new_request_abandons_the_prompt);
    RUN_TEST(test_sec3_1_no_prompt_without_a_verifier_or_room);
    RUN_TEST(test_sec3_4_a_response_with_no_count_or_no_verifier_fails);
    RUN_TEST(test_sec3_4_response_without_a_prompt_is_refused);
    RUN_TEST(test_sec3_4_the_exchange_is_single_use);
    RUN_TEST(test_sec3_4_wrong_message_number_is_refused);
    RUN_TEST(test_slot_past_the_pool_is_refused);
#endif
    RUN_TEST(test_sec5_the_connection_has_the_user_of_its_request);
    return UNITY_END();
}
