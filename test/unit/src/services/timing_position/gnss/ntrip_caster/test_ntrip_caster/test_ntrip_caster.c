// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the NTRIP caster codec (services/timing_position/gnss/ntrip_caster.h).
//
// The documents for this suite:
//
// - [N1] RTCM "Networked Transport of RTCM via Internet Protocol (Ntrip) Version 1.0", the free
//   copy (sec 3.5, 4, 5.1, 5.2, 6, Table 1, Appendix A). It prints the source-table header block,
//   the ENDSOURCETABLE terminator, the ";" field delimiter, and the 19-field STR record table. It
//   also prints a complete "SOURCETABLE 200 OK" example.
// - [N2] software.rtcm-ntrip.org/wiki/STR. It has the same 19-field STR table, with the permitted
//   content of each field. Latitude and longitude are a decimal number with two digits after the
//   dot, and nmea is 1 or 0.
// - RFC 9112 (sec 2.1, 2.2, 3, 4), RFC 9110 (sec 5.1, 8.6, 15.5.2, 15.5.5), RFC 7617 sec 2.
// - [N1] sec 3.5: in message format and status code, the NtripClient-NtripCaster communication is
//   compatible with HTTP 1.1. Thus the HTTP RFCs apply.
//
// Not available: RTCM 10410.1 (Ntrip Version 2.0) is for members only. The free copy of [N1] does
// not show Figures 2-4 (the request and reply message forms). Each one points to the official RTCM
// documentation at http://www.rtcm.org/orderinfo.php. Thus no document here sets these items:
//
// - the "ICY 200 OK" line;
// - the form of the "Ntrip-Version: Ntrip/2.0" header;
// - the gnss/data and gnss/sourcetable media types.
//
// Every case for those items asserts properties. The two versions give different responses. A
// stream response is not a source-table response. Each response is a complete message. The codec
// refuses a buffer that is too small. The cases do not assert the exact octets.
//
// test_ntrip_v1_sourcetable_server_field FAILS. [N1] sec 6 sets the Server field of the
// source-table:
//
// ```
// Server: <NtripCasterIdentifier>/<NtripVersion>
// ```
//
// The text after the slash is an Ntrip version number (for example NtripV1.0 or 1.0). With it, an
// NtripClient knows which version of Ntrip an NtripCaster supports. Appendix A prints
// "Server : NTRIP Caster 1.5.5/1.0". ntrip_caster.c writes "Server: PC", with no slash and no
// version. Thus a client that conforms cannot learn the version of the caster.
//
// The main cases are test_str_record_field_positions and test_sourcetable_frames_its_body. Both
// rest on [N1] sec 6 / Table 1 and [N2]. Those publish the field order, the delimiter, the terminator,
// and what Content-Length counts.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "services/timing_position/gnss/ntrip_caster/ntrip_caster.h"

#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
}

static embed_bool req(const char *s, NtripRequest *out)
{
    return protocore_ntrip_request_parse(s, EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (s), .cap = MMGR_CARCER_MAX),
                                         out);
}

// RFC 9112 sec 2.1: `HTTP-message = start-line CRLF *( field-line CRLF ) CRLF [ message-body ]`.
// Only an empty line ends the header section. Thus each prefix before that line is an incomplete
// request. The parser must ask for more bytes, and must not act on a half-read request line.
//
// RFC 9112 sec 3: `request-line = method SP request-target SP HTTP-version`. RFC 9112 sec 2.2: a
// recipient MAY accept a single LF as a line terminator, and ignore a CR before it. Thus the
// bare-LF form parses to the same request.
void test_rfc9112_header_block_terminates_the_request(void)
{
    static const char *const FULL = "GET /BASE1 HTTP/1.1\r\n"
                                    "Host: caster.example\r\n"
                                    "Ntrip-Version: Ntrip/2.0\r\n"
                                    "User-Agent: NTRIP rover\r\n"
                                    "\r\n";
    NtripRequest r;
    const embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (FULL), .cap = MMGR_CARCER_MAX);
    for (embed_word have = 0; have < n; have++)
    {
        TEST_ASSERT_FALSE(protocore_ntrip_request_parse(FULL, have, &r));
    }
    TEST_ASSERT_TRUE(protocore_ntrip_request_parse(FULL, n, &r));
    TEST_ASSERT_TRUE(r.complete);
    TEST_ASSERT_TRUE(r.is_get);
    TEST_ASSERT_EQUAL_STRING("BASE1", r.mountpoint);
    TEST_ASSERT_FALSE(r.want_sourcetable);

    TEST_ASSERT_TRUE(req("GET /BASE1 HTTP/1.0\nUser-Agent: NTRIP rover\n\n", &r));
    TEST_ASSERT_TRUE(r.is_get);
    TEST_ASSERT_EQUAL_STRING("BASE1", r.mountpoint);
}

// RFC 7617 sec 2 joins the user-id, a single colon (':') character, and the password. It then
// encodes the result in Base64, and prints the worked example:
//
// ```
//   If the user agent wishes to send the user-id "Aladdin" and password "open sesame", it would
//   use the following header field:
//      Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==
// ```
//
// [N1] sec 5.2 names the same pair for an NTRIP client. The password uses the HTTP Basic
// Authentication Scheme: user-ID and password, with a single colon between them, in a base64
// string.
//
// Its length is arithmetic on that definition: "Aladdin:open sesame" is 7 + 1 + 11 = 19 octets, and
// Base64 (RFC 4648 sec 4) emits 4 characters per 3 octets with the last group padded. Thus
// 19 = 6*3 + 1 gives 6 full groups (24 characters) plus one padded group (4) = 28, ending "==".
void test_rfc7617_basic_credentials(void)
{
    static const char *const WITH_AUTH = "GET /BASE1 HTTP/1.1\r\n"
                                         "Ntrip-Version: Ntrip/2.0\r\n"
                                         "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n"
                                         "\r\n";
    NtripRequest r;
    TEST_ASSERT_TRUE(req(WITH_AUTH, &r));
    TEST_ASSERT_NOT_NULL(r.auth_b64);
    TEST_ASSERT_EQUAL_UINT16(28, r.auth_b64_len);
    TEST_ASSERT_EQUAL_MEMORY("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", r.auth_b64, 28);

    // No Authorization line means no credentials, and not empty credentials: an empty span would authenticate as the
    // user-id "" with password "".
    TEST_ASSERT_TRUE(req("GET /BASE1 HTTP/1.1\r\n\r\n", &r));
    TEST_ASSERT_NULL(r.auth_b64);
    TEST_ASSERT_EQUAL_UINT16(0, r.auth_b64_len);
}

// RFC 9110 sec 5.1: field names are case-insensitive. The parser must find the credentials and
// the version for each case form of the field names.
void test_rfc9110_header_names_are_case_insensitive(void)
{
    NtripRequest r;
    TEST_ASSERT_TRUE(req("GET /M1 HTTP/1.1\r\nntrip-version: Ntrip/2.0\r\n"
                         "AUTHORIZATION: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n",
                         &r));
    TEST_ASSERT_EQUAL_INT(NTRIP_V2, (int)r.version);
    TEST_ASSERT_EQUAL_MEMORY("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", r.auth_b64, 28);
}

// RTCM 10410.1 (Ntrip 2.0) sets the form of the version header, and it is not available. Thus the
// test asserts only the distinction. A request with the version header, and one without it, must
// not resolve to the same revision, because the two get different reply forms. A request with no
// version header is the legacy revision by construction, because that revision had no header.
void test_the_version_header_discriminates_the_two_revisions(void)
{
    NtripRequest v1;
    NtripRequest v2;
    TEST_ASSERT_TRUE(req("GET /BASE1 HTTP/1.0\r\nUser-Agent: NTRIP r\r\n\r\n", &v1));
    TEST_ASSERT_TRUE(req("GET /BASE1 HTTP/1.1\r\nNtrip-Version: Ntrip/2.0\r\n\r\n", &v2));

    TEST_ASSERT_EQUAL_INT(NTRIP_V1, (int)v1.version);
    TEST_ASSERT_TRUE(v1.version != v2.version);
}

// [N1] sec 6: to request a source-table from the NtripCaster, the NtripClient sends the client
// message (see Fig. 3) with no mountpoint parameter. A request-target of "/" carries no mountpoint.
// Thus it is the source-table request. Each other target names a stream.
void test_ntrip_a_request_without_a_mountpoint_asks_for_the_source_table(void)
{
    NtripRequest r;
    TEST_ASSERT_TRUE(req("GET / HTTP/1.1\r\n\r\n", &r));
    TEST_ASSERT_TRUE(r.is_get);
    TEST_ASSERT_TRUE(r.want_sourcetable);
    TEST_ASSERT_EQUAL_STRING("", r.mountpoint);

    TEST_ASSERT_TRUE(req("GET /BASE1 HTTP/1.1\r\n\r\n", &r));
    TEST_ASSERT_FALSE(r.want_sourcetable);
    TEST_ASSERT_EQUAL_STRING("BASE1", r.mountpoint);
}

// [N1] sec 4: the NtripServer-NtripCaster communication adds the message format 'SOURCE' to HTTP.
// With a SOURCE message, a base pushes a stream in, and a rover does not pull one out. Thus it is
// not a GET, and the answer must not be a stream. RFC 9112 sec 3.1 makes the method a
// case-sensitive token. Thus POST is also not a GET.
//
// [N2] field 2 caps a mountpoint at 100 characters; this codec's own bound is
// PROTOCORE_NTRIP_MOUNT_MAX. A longer name is the name of no mount, and a cut one could be the name of another. Thus
// the request asks for the source table.
void test_non_get_requests_and_the_mountpoint_bound(void)
{
    NtripRequest r;
    TEST_ASSERT_TRUE(req("POST /BASE1 HTTP/1.1\r\n\r\n", &r));
    TEST_ASSERT_TRUE(r.complete);
    TEST_ASSERT_FALSE(r.is_get);

    TEST_ASSERT_TRUE(req("SOURCE pass /BASE1\r\n\r\n", &r));
    TEST_ASSERT_FALSE(r.is_get);

    char big[256];
    embed_word o = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (big + o), .src = ("GET /"), .bytes = (5));
    o += 5;
    for (unsigned i = 0; i < PROTOCORE_NTRIP_MOUNT_MAX + 8; i++)
    {
        big[o++] = 'A';
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (big + o), .src = (" HTTP/1.1\r\n\r\n"), .bytes = (13));
    o += 13;
    TEST_ASSERT_TRUE(protocore_ntrip_request_parse(big, o, &r));
    TEST_ASSERT_EQUAL_STRING("", r.mountpoint);
    TEST_ASSERT_TRUE(r.want_sourcetable);

    // The longest name that fits, and one character more.
    for (embed_word name = PROTOCORE_NTRIP_MOUNT_MAX - 1u; name <= PROTOCORE_NTRIP_MOUNT_MAX; name++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (big + 5u + name), .src = ("\r\n\r\n"), .bytes = 4u);
        TEST_ASSERT_TRUE(protocore_ntrip_request_parse(big, 5u + name + 4u, &r));
        TEST_ASSERT_EQUAL_INT(name == PROTOCORE_NTRIP_MOUNT_MAX, r.want_sourcetable);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (big + 5u + name), .val = (embed_u8)'A', .bytes = 4u);
    }
    TEST_ASSERT_TRUE(req("get /BASE1 HTTP/1.1\r\n\r\n", &r));
    TEST_ASSERT_FALSE_MESSAGE(r.is_get, "RFC 9110 sec 9.1: the method is case-sensitive");
}

// Copy the value of header @p name out of a response head, or "" if absent.
static void header_value_of(const char *resp, const char *name, char *out, embed_word cap)
{
    out[0] = '\0';
    const embed_word nl = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (name), .cap = MMGR_CARCER_MAX);
    for (const char *line_end =
             ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (resp), .cap = MMGR_CARCER_MAX,
                                                .other = ("\r\n"), .other_cap = MMGR_CARCER_MAX));
         line_end; line_end = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (line_end + 2),
                                                                 .cap = MMGR_CARCER_MAX, .other = ("\r\n"),
                                                                 .other_cap = MMGR_CARCER_MAX)))
    {
        const char *const p = line_end + 2;
        if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (p), .other = (name), .cap = (nl), .ci = EMBED_FALSE) <
             (embed_word)(nl)) != 0 ||
            p[nl] != ':')
        {
            continue;
        }
        const char *v = p + nl + 1;
        while (*v == ' ')
        {
            v++;
        }
        const char *e =
            ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (v), .cap = MMGR_CARCER_MAX,
                                               .other = ("\r\n"), .other_cap = MMGR_CARCER_MAX));
        embed_word len =
            e ? (embed_word)(e - v) : EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v), .cap = MMGR_CARCER_MAX);
        if (len >= cap)
        {
            len = cap - 1;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (v), .bytes = (len));
        out[len] = '\0';
        return;
    }
}

// The reply forms are in RTCM 10410.1, and in the figures that the free copy of [N1] does not show.
// Thus the test asserts no octet of either status line. The assertions hold for each content of
// those forms:
//   - the two revisions do not share one reply, or a rover that announced its revision gets an
//     answer meant for the other one,
//   - each reply is a complete message, which RFC 9112 sec 2.1 ends with an empty line. Thus the
//     rover knows where the RTCM stream starts,
//   - a buffer that cannot hold the reply yields 0, never a truncated head.
void test_stream_response_is_one_complete_message_per_revision(void)
{
    char v1[256];
    char v2[256];

    embed_word n1 = protocore_ntrip_build_stream_response(v1, EMBED_SIZEOF(v1), NTRIP_V1);
    embed_word n2 = protocore_ntrip_build_stream_response(v2, EMBED_SIZEOF(v2), NTRIP_V2);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n1);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n2);

    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (v1), .other = (v2),
                                          .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)));
    TEST_ASSERT_EQUAL_MEMORY("\r\n\r\n", v1 + n1 - 4, 4);
    TEST_ASSERT_EQUAL_MEMORY("\r\n\r\n", v2 + n2 - 4, 4);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v1), .cap = MMGR_CARCER_MAX),
                             (embed_u32)n1);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (v2), .cap = MMGR_CARCER_MAX),
                             (embed_u32)n2);

    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_ntrip_build_stream_response(v1, 4, NTRIP_V1));
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_ntrip_build_stream_response(v2, 8, NTRIP_V2));
}

// A rover must be able to tell a stream from a source-table, with no parse of the body. Thus the
// two V2 replies cannot carry the same media type. RTCM 10410.1 sets the media types, and this test
// cannot assert them.
void test_a_stream_response_is_not_a_sourcetable_response(void)
{
    char stream[256];
    char table[512];
    char a[64];
    char b[64];
    NtripMount m;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(m)));
    m.mountpoint = "BASE1";

    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_ntrip_build_stream_response(stream, EMBED_SIZEOF(stream), NTRIP_V2));
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_ntrip_build_sourcetable(table, EMBED_SIZEOF(table), NTRIP_V2, &m, 1));

    header_value_of(stream, "Content-Type", a, EMBED_SIZEOF(a));
    header_value_of(table, "Content-Type", b, EMBED_SIZEOF(b));
    TEST_ASSERT_TRUE(a[0] != '\0');
    TEST_ASSERT_TRUE(b[0] != '\0');
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (a), .other = (b), .cap = MMGR_CARCER_MAX,
                                          .ci = EMBED_FALSE)));
}

// The V2 replies are HTTP. Thus RFC 9112 sec 4 sets their first line, and the codes come from RFC
// 9110:
//
// ```
//   status-line = HTTP-version SP status-code SP [ reason-phrase ]
//   status-code = 3DIGIT
//
//   sec 15.5.5, 404: "the origin server did not find a current representation for the target
//                     resource", which is an unknown mountpoint.
//   sec 15.5.2, 401: "The server generating a 401 response MUST send a WWW-Authenticate header
//                     field (Section 11.6.1) containing at least one challenge" - so the challenge
//                     is not optional, and RFC 7617 sec 2 names the scheme "Basic", which [N1]
//                     sec 5.2 is the scheme NTRIP uses.
// ```
//
// The V1 error lines are in the figures that the free copy does not show. The test asserts only
// that they differ.
void test_rfc9110_error_and_unauthorized_responses(void)
{
    char out[256];
    char v1_err[256];
    char v1_401[256];

    embed_word n = protocore_ntrip_build_error_response(out, EMBED_SIZEOF(out), NTRIP_V2);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);
    TEST_ASSERT_EQUAL_MEMORY("HTTP/1.1 404 ", out, 13);

    n = protocore_ntrip_build_unauthorized_response(out, EMBED_SIZEOF(out), NTRIP_V2);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);
    TEST_ASSERT_EQUAL_MEMORY("HTTP/1.1 401 ", out, 13);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\r\nWWW-Authenticate: Basic"), .other_cap = MMGR_CARCER_MAX)));

    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_ntrip_build_error_response(v1_err, EMBED_SIZEOF(v1_err), NTRIP_V1));
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_ntrip_build_unauthorized_response(v1_401, EMBED_SIZEOF(v1_401), NTRIP_V1));
    TEST_ASSERT_NOT_EQUAL(0, (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (v1_err), .other = (v1_401),
                                          .cap = MMGR_CARCER_MAX, .ci = EMBED_FALSE)));

    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_ntrip_build_error_response(out, 4, NTRIP_V2));
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_ntrip_build_unauthorized_response(out, 4, NTRIP_V2));
}

// [N1] sec 6: the semicolon character ';' is the field delimiter of all data fields in the
// source-table records.
static unsigned fields_in(const char *rec)
{
    unsigned n = 1;
    for (const char *p = rec; *p; p++)
    {
        if (*p == ';')
        {
            n++;
        }
    }
    return n;
}

// Copy field @p idx (0-based; [N1] Table 1 and [N2] number the same fields from 1) into @p out.
static void field_at(const char *rec, unsigned idx, char *out, embed_word cap)
{
    unsigned n = 0;
    const char *start = rec;
    for (const char *p = rec;; p++)
    {
        if (*p == ';' || *p == '\0')
        {
            if (n == idx)
            {
                embed_word len = (embed_word)(p - start);
                if (len >= cap)
                {
                    len = cap - 1;
                }
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (start), .bytes = (len));
                out[len] = '\0';
                return;
            }
            if (*p == '\0')
            {
                break;
            }
            n++;
            start = p + 1;
        }
    }
    out[0] = '\0';
}

static void assert_field(const char *rec, unsigned idx, const char *want)
{
    char f[64];
    field_at(rec, idx, f, EMBED_SIZEOF(f));
    TEST_ASSERT_EQUAL_STRING_MESSAGE(want, f, rec);
}

static embed_bool field_is_one_of(const char *rec, unsigned idx, const char *const *allowed, unsigned count)
{
    char f[64];
    field_at(rec, idx, f, EMBED_SIZEOF(f));
    for (unsigned i = 0; i < count; i++)
    {
        if ((!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (f), .other = (allowed[i]), .cap = MMGR_CARCER_MAX,
                         .ci = EMBED_FALSE)) == 0)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// [N1] Table 1 and [N2] publish the STR record as 19 numbered fields in this order (1-based):
//
// ```
//    1 type=STR      2 mountpoint    3 identifier   4 format        5 format-details
//    6 carrier       7 nav-system    8 network      9 country      10 latitude
//   11 longitude    12 nmea         13 solution    14 generator    15 compression
//   16 authentication  17 fee       18 bitrate     19 misc
// ```
//
// Thus the 0-based positions in these assertions are one less. Each client reads a record wrong if
// its fields are in other positions, because the format carries no names.
//
// [N2] also sets the permitted content of the fields that this codec fills on its own:
//
// ```
//   carrier   Number, [N1] Table 1: 0 = no carrier phase, 1 = L1, 2 = L1&L2
//   nmea      "Content: 1 or 0"
//   solution  "Content: 1 or 0" (0 = single base, 1 = network)
//   auth      "Content: B, D, N or a comma separated list of these"
//   fee       "Content: Y or N"
// ```
//
// The test asserts them as the published sets, and not as the specific choice of this codec.
void test_str_record_field_positions(void)
{
    static const char *const BIT01[] = {"0", "1"};
    static const char *const CARRIER[] = {"0", "1", "2"};
    static const char *const AUTH[] = {"N", "B", "D"};
    static const char *const FEE[] = {"Y", "N"};

    NtripMount m;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(m)));
    m.mountpoint = "BASE1";
    m.identifier = "Lab roof";
    m.format_details = "1005(1),1006(10)";
    m.nav_system = "GPS+GLO";
    m.country = "USA";
    m.generator = "ProtoCore";
    m.lat_deg = 44.07;
    m.lon_deg = -121.31;
    m.nmea_required = EMBED_FALSE;

    char rec[256];
    embed_word n = protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &m);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (rec), .cap = MMGR_CARCER_MAX),
                             (embed_u32)n);
    TEST_ASSERT_EQUAL_UINT32(19, fields_in(rec));

    assert_field(rec, 0, "STR");              // field 1, "Content: STR"
    assert_field(rec, 1, "BASE1");            // field 2, mountpoint
    assert_field(rec, 2, "Lab roof");         // field 3, identifier
    assert_field(rec, 4, "1005(1),1006(10)"); // field 5, format-details
    assert_field(rec, 6, "GPS+GLO");          // field 7, nav-system
    assert_field(rec, 8, "USA");              // field 9, ISO 3166 country code, 3 characters
    assert_field(rec, 13, "ProtoCore");       // field 14, generator

    TEST_ASSERT_TRUE(field_is_one_of(rec, 5, CARRIER, 3)); // field 6, carrier
    TEST_ASSERT_TRUE(field_is_one_of(rec, 11, BIT01, 2));  // field 12, nmea
    TEST_ASSERT_TRUE(field_is_one_of(rec, 12, BIT01, 2));  // field 13, solution
    TEST_ASSERT_TRUE(field_is_one_of(rec, 15, AUTH, 3));   // field 16, authentication
    TEST_ASSERT_TRUE(field_is_one_of(rec, 16, FEE, 2));    // field 17, fee

    // field 12 nmea: "Caster requires NMEA input (1) or not (0)". Thus the flag is the digit.
    assert_field(rec, 11, "0");
    m.nmea_required = EMBED_TRUE;
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &m));
    assert_field(rec, 11, "1");

    // A record with no mountpoint names no stream. The codec does not write half of a record that
    // does not fit, because a truncated record shifts every field after the cut.
    m.mountpoint = EMBED_NULL;
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &m));
    m.mountpoint = "BASE1";
    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_ntrip_build_str_record(rec, 8, &m));
}

// [N1] Table 1 fields 10 and 11, and [N2]: latitude and longitude are a decimal number with two
// digits after the dot. Two digits exactly. Thus a third decimal rounds into the second, and the
// codec pads a value with fewer.
//
// ```
//   50.12 and 8.68 are the coordinates [N1] Appendix A prints for STR;FFMJ2;Frankfurt.
//   -33.92 is the latitude it prints for STR;SYDN0;Sydney, a southern base.
//   44.069 rounds to 44.07; 8.6 pads to 8.60.
// ```
void test_str_record_latitude_and_longitude_carry_two_decimals(void)
{
    NtripMount m;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(m)));
    m.mountpoint = "M";
    char rec[256];

    m.lat_deg = 50.12;
    m.lon_deg = 8.68;
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &m));
    assert_field(rec, 9, "50.12");
    assert_field(rec, 10, "8.68");

    m.lat_deg = -33.92;
    m.lon_deg = 151.23;
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &m));
    assert_field(rec, 9, "-33.92");
    assert_field(rec, 10, "151.23");

    m.lat_deg = 44.069;
    m.lon_deg = 8.6;
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &m));
    assert_field(rec, 9, "44.07");
    assert_field(rec, 10, "8.60");
}

// A mount with only its mountpoint must still give a record that every client can index. Thus the
// test asserts the field count, and the positions after the gaps.
//
// No document publishes a default for field 5 (format-details) or field 7 (nav-system). [N1]
// Table 1 and [N2] give only their definition and content type. Thus the test does not assert their
// default text. It asserts only that the fields are not empty, because an empty field 7 advertises
// a stream for no navigation system. The header ntrip_caster.h, line 93, does publish the generator default
// ("null -> 'PC'"). Thus the test asserts that one. The "0.00" of field 10 is the two-decimal form
// that [N1] Table 1 requires for a latitude of 0.
//
// Field 9 (country) stays empty. It is an ISO 3166 country code of exactly 3 characters. The codec
// cannot make up three characters for a caster that did not state its location.
void test_str_record_unset_fields_keep_the_layout(void)
{
    NtripMount m;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(m)));
    m.mountpoint = "M";

    char rec[256];
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)protocore_ntrip_build_str_record(rec, EMBED_SIZEOF(rec), &m));
    TEST_ASSERT_EQUAL_UINT32(19, fields_in(rec));

    assert_field(rec, 0, "STR");
    assert_field(rec, 1, "M");
    assert_field(rec, 8, "");
    assert_field(rec, 9, "0.00");
    assert_field(rec, 13, "PC");

    char f[64];
    field_at(rec, 4, f, EMBED_SIZEOF(f));
    TEST_ASSERT_TRUE_MESSAGE(f[0] != '\0', "format-details");
    field_at(rec, 6, f, EMBED_SIZEOF(f));
    TEST_ASSERT_TRUE_MESSAGE(f[0] != '\0', "nav-system");
}

// Read the "Content-Length" value, or -1 if it is absent. RFC 9110 sec 8.6:
// `Content-Length = 1*DIGIT`, a decimal non-negative integer count of octets.
static long content_length_of(const char *s)
{
    char v[32];
    header_value_of(s, "Content-Length", v, EMBED_SIZEOF(v));
    if (v[0] < '0' || v[0] > '9')
    {
        return -1;
    }
    long n = 0;
    for (const char *p = v; *p >= '0' && *p <= '9'; p++)
    {
        n = n * 10 + (*p - '0');
    }
    return n;
}

// [N1] sec 6 sets the whole source-table response. The header block is:
//
// ```
//   Server: <NtripCasterIdentifier>/<NtripVersion><CR><LF>
//   Content-Type: text/plain<CR><LF>
//   Content-Length: <Content-Length><CR><LF>
//   <CR><LF>
// ```
//
// The source-table records follow it. The content-length is the size of the source-table records,
// as a decimal count of octets (for example 'Content-Length: 243'). The string ENDSOURCETABLE marks
// the end of the source-table. Appendix A prints the V1 status line "SOURCETABLE 200 OK" over
// exactly that block.
//
// Thus the V1 response has the status line and the media type. It has a Content-Length equal to
// the octets after the blank line. It has one ";"-delimited STR record for each mountpoint, in the
// given order, and the terminator last. RTCM 10410.1 sets the V2 header block. Thus the test
// asserts only the frame there: the status line of RFC 9112 sec 4, and the same Content-Length
// arithmetic.
void test_ntrip_sourcetable_frames_its_body(void)
{
    NtripMount mounts[3];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (mounts), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(mounts)));
    mounts[0].mountpoint = "BASE1";
    mounts[0].identifier = "Roof";
    mounts[0].lat_deg = 44.07;
    mounts[0].lon_deg = -121.31;
    mounts[1].mountpoint = "BASE2";
    mounts[1].country = "DEU";
    mounts[1].lat_deg = 52.52;
    mounts[1].lon_deg = 13.40;
    mounts[2].mountpoint = "BASE3";
    mounts[2].nmea_required = EMBED_TRUE;

    char out[2048];
    char ctype[64];

    embed_word n = protocore_ntrip_build_sourcetable(out, EMBED_SIZEOF(out), NTRIP_V1, mounts, 3);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX),
                             (embed_u32)n);
    TEST_ASSERT_EQUAL_MEMORY("SOURCETABLE 200 OK\r\n", out, 20);
    header_value_of(out, "Content-Type", ctype, EMBED_SIZEOF(ctype));
    TEST_ASSERT_EQUAL_STRING("text/plain", ctype);

    const char *body =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX));
    TEST_ASSERT_NOT_NULL(body);
    body += 4;
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX),
                             (embed_u32)content_length_of(out));

    unsigned records = 0;
    for (const char *p = body;
         (p = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (p), .cap = MMGR_CARCER_MAX,
                                                 .other = ("STR;"), .other_cap = MMGR_CARCER_MAX))) != EMBED_NULL;
         p += 4)
    {
        records++;
    }
    TEST_ASSERT_EQUAL_UINT32(3, records);
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("STR;BASE1;"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("STR;BASE2;"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_NOT_NULL(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("STR;BASE3;"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_TRUE(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("STR;BASE1;"), .other_cap = MMGR_CARCER_MAX)) <
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("STR;BASE2;"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_TRUE(
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("STR;BASE2;"), .other_cap = MMGR_CARCER_MAX)) <
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX,
                                           .other = ("STR;BASE3;"), .other_cap = MMGR_CARCER_MAX)));
    TEST_ASSERT_EQUAL_MEMORY("ENDSOURCETABLE\r\n",
                             body + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX) - 16,
                             16);

    n = protocore_ntrip_build_sourcetable(out, EMBED_SIZEOF(out), NTRIP_V2, mounts, 3);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);
    TEST_ASSERT_EQUAL_MEMORY("HTTP/1.1 200 ", out, 13);
    body = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                              .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)) +
           4;
    TEST_ASSERT_EQUAL_UINT32((embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX),
                             (embed_u32)content_length_of(out));
    TEST_ASSERT_EQUAL_MEMORY("ENDSOURCETABLE\r\n",
                             body + EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (body), .cap = MMGR_CARCER_MAX) - 16,
                             16);
}

// [N1] sec 6: the Server field of a source-table response is
// `Server: <NtripCasterIdentifier>/<NtripVersion>`. The section defines both halves. Before the
// slash is an NtripCaster identifier that the NtripCaster operator chooses. After it is an Ntrip
// version number (for example NtripV1.0 or 1.0). With it, an NtripClient knows which version of
// Ntrip an NtripCaster supports. Appendix A prints "Server : NTRIP Caster 1.5.5/1.0".
//
// This case FAILS: ntrip_caster.c writes "Server: PC", with no slash and no version. Thus a client
// that reads it cannot learn the revision of the caster. The test asserts only the separator and a
// non-empty version, because the operator chooses the identifier before it.
void test_ntrip_v1_sourcetable_server_field(void)
{
    NtripMount m;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&m), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(m)));
    m.mountpoint = "BASE1";

    char out[1024];
    char server[64];
    TEST_ASSERT_GREATER_THAN_UINT32(
        0, (embed_u32)protocore_ntrip_build_sourcetable(out, EMBED_SIZEOF(out), NTRIP_V1, &m, 1));
    header_value_of(out, "Server", server, EMBED_SIZEOF(server));

    const char *slash = ((char *)(embed_address)EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = (server),
                                                           .cap = MMGR_CARCER_MAX, .byte = (embed_u8)('/')));
    TEST_ASSERT_NOT_NULL_MESSAGE(slash, server);
    TEST_ASSERT_TRUE_MESSAGE(slash > server, server);
    TEST_ASSERT_TRUE_MESSAGE(slash[1] != '\0', server);
}

// An empty caster still answers with a correct source-table, because [N1] sec 6 ends every one
// with ENDSOURCETABLE. Thus the body is only that string. Its length is arithmetic: "ENDSOURCETABLE"
// is 14 characters, plus the CRLF that closes the line, = 16 octets.
//
// A buffer too small for the whole table gives 0. Half a source-table ends in the middle of a
// record. A client that reads it stores a stream description that the caster never advertised.
void test_ntrip_sourcetable_empty_and_overflow(void)
{
    NtripMount mounts[3];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (mounts), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(mounts)));
    mounts[0].mountpoint = "BASE1";
    mounts[1].mountpoint = "BASE2";
    mounts[2].mountpoint = "BASE3";

    char out[2048];
    embed_word n = protocore_ntrip_build_sourcetable(out, EMBED_SIZEOF(out), NTRIP_V2, EMBED_NULL, 0);
    TEST_ASSERT_GREATER_THAN_UINT32(0, (embed_u32)n);
    const char *body =
        ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (out), .cap = MMGR_CARCER_MAX,
                                           .other = ("\r\n\r\n"), .other_cap = MMGR_CARCER_MAX)) +
        4;
    TEST_ASSERT_EQUAL_STRING("ENDSOURCETABLE\r\n", body);
    TEST_ASSERT_EQUAL_UINT32(16, (embed_u32)content_length_of(out));

    TEST_ASSERT_EQUAL_UINT32(0, (embed_u32)protocore_ntrip_build_sourcetable(out, 64, NTRIP_V2, mounts, 3));
}

// The target ends at a space, at a line end, or at a query. A target with no slash in front names its mountpoint too.
void test_the_end_of_the_target(void)
{
    static const char *const REQUESTS[] = {
        "GET /BASE1 HTTP/1.1\r\n\r\n", "GET /BASE1?x=1 HTTP/1.1\r\n\r\n", "GET /BASE1\r\n\r\n", "GET /BASE1\n\n",
        "GET \t BASE1 HTTP/1.1\n\n",
    };
    NtripRequest r;
    for (embed_word at = 0u; at < EMBED_SIZEOF(REQUESTS) / EMBED_SIZEOF(REQUESTS[0]); at++)
    {
        TEST_ASSERT_TRUE(req(REQUESTS[at], &r));
        TEST_ASSERT_TRUE(r.is_get);
        TEST_ASSERT_FALSE(r.want_sourcetable);
        TEST_ASSERT_EQUAL_STRING("BASE1", r.mountpoint);
    }
    TEST_ASSERT_TRUE(req("GET X HTTP/1.1\r\n\r\n", &r));
    TEST_ASSERT_EQUAL_STRING("X", r.mountpoint);
    TEST_ASSERT_TRUE(req("GET \r\n\r\n", &r));
    TEST_ASSERT_TRUE(r.want_sourcetable);
}

// A header block ends at an empty line alone. Each other row of CR and LF is a part of the block.
void test_a_line_end_alone_does_not_end_the_block(void)
{
    static const char *const OPEN[] = {"GET /B HTTP/1.1\r\nA: b\r\n", "GET /B HTTP/1.1\r\n\rA: b\r",
                                       "GET /B HTTP/1.1\rA\r\nB",     "GET /B HTTP/1.1\r\n\r",
                                       "GET /B HTTP/1.1\n",           "GET /B\r\n\rx\r\n"};
    NtripRequest r;
    for (embed_word at = 0u; at < EMBED_SIZEOF(OPEN) / EMBED_SIZEOF(OPEN[0]); at++)
    {
        TEST_ASSERT_FALSE_MESSAGE(req(OPEN[at], &r), OPEN[at]);
        TEST_ASSERT_FALSE(r.complete);
    }
}

// An Ntrip-Version with another number is version 1. An Authorization with another scheme, or with no text, gives no
// credentials.
void test_headers_with_another_value(void)
{
    NtripRequest r;
    TEST_ASSERT_TRUE(req("GET /B HTTP/1.1\r\nNtrip-Version: Ntrip/1.0\r\nAuthorization: Bearer abc\r\n\r\n", &r));
    TEST_ASSERT_EQUAL_INT(NTRIP_V1, r.version);
    TEST_ASSERT_NULL(r.auth_b64);
    TEST_ASSERT_TRUE(req("GET /B HTTP/1.1\r\nNtrip-Version:\r\nAuthorization: \t \r\n\r\n", &r));
    TEST_ASSERT_EQUAL_INT(NTRIP_V1, r.version);
    TEST_ASSERT_NULL(r.auth_b64);
    TEST_ASSERT_TRUE(req("GET /B HTTP/1.1\r\nNtrip-Version: Ntrip/2.0\r\n\r\n", &r));
    TEST_ASSERT_EQUAL_INT(NTRIP_V2, r.version);
}

// A coordinate that is not on the Earth gets no record. A NaN and an infinity are such coordinates. A small negative
// one keeps its sign.
void test_a_record_needs_a_coordinate_on_the_earth(void)
{
    static const double ZERO = 0.0;
    const double BAD[] = {90.01, -90.01, 1e300, -1e300, 1.0 / ZERO, ZERO / ZERO};
    char out[256];
    NtripMount m = {.mountpoint = "BASE1", .lat_deg = -0.25, .lon_deg = -360.0};
    TEST_ASSERT_TRUE(protocore_ntrip_build_str_record(out, EMBED_SIZEOF(out), &m) > 0u);
    TEST_ASSERT_NOT_NULL(EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = out, .cap = EMBED_SIZEOF(out),
                                    .other = ";-0.25;-360.00;", .other_cap = EMBED_SIZEOF(";-0.25;-360.00;"),
                                    .ci = EMBED_FALSE));
    for (embed_word at = 0u; at < EMBED_SIZEOF(BAD) / EMBED_SIZEOF(BAD[0]); at++)
    {
        m.lat_deg = BAD[at];
        m.lon_deg = 0.0;
        TEST_ASSERT_EQUAL_UINT(0u, protocore_ntrip_build_str_record(out, EMBED_SIZEOF(out), &m));
        m.lat_deg = 0.0;
        m.lon_deg = 5.0 * BAD[at];
        TEST_ASSERT_EQUAL_UINT(0u, protocore_ntrip_build_str_record(out, EMBED_SIZEOF(out), &m));
    }
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ntrip_build_str_record(out, EMBED_SIZEOF(out), EMBED_NULL));
    m.mountpoint = EMBED_NULL;
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ntrip_build_str_record(out, EMBED_SIZEOF(out), &m));
}

// Each capacity below the whole source-table gives nothing, wherever the table gets cut. A record that is too long for
// its line gives no table.
void test_a_sourcetable_fits_whole_or_not_at_all(void)
{
    static char out[1024];
    static char long_text[201];
    NtripMount mounts[2] = {{.mountpoint = "BASE1", .lat_deg = 1.0, .lon_deg = 2.0},
                            {.mountpoint = "BASE2", .lat_deg = -1.0, .lon_deg = -2.0}};
    static const NtripVersion VERSIONS[2] = {NTRIP_V1, NTRIP_V2};
    for (embed_word at = 0u; at < 2u; at++)
    {
        const embed_word whole = protocore_ntrip_build_sourcetable(out, EMBED_SIZEOF(out), VERSIONS[at], mounts, 2u);
        TEST_ASSERT_TRUE(whole > 0u);
        for (embed_word cap = 1u; cap <= whole; cap++)
        {
            TEST_ASSERT_EQUAL_UINT(0u, protocore_ntrip_build_sourcetable(out, cap, VERSIONS[at], mounts, 2u));
        }
        TEST_ASSERT_EQUAL_UINT(whole, protocore_ntrip_build_sourcetable(out, whole + 1u, VERSIONS[at], mounts, 2u));
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_text, .val = 'x', .bytes = EMBED_SIZEOF(long_text) - 1u);
    mounts[1].identifier = long_text;
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ntrip_build_sourcetable(out, EMBED_SIZEOF(out), NTRIP_V1, mounts, 2u));
}

// The answer to another method has the form of the version that the client speaks, and it fits whole or not at all.
void test_rfc9110_s15_5_6_another_method_gets_the_allowed_one(void)
{
    char out[160];
    NtripRequest r;
    TEST_ASSERT_TRUE(req("POST /BASE1 HTTP/1.1\r\nNtrip-Version: Ntrip/2.0\r\n\r\n", &r));
    TEST_ASSERT_FALSE(r.is_get);
    TEST_ASSERT_EQUAL_INT(NTRIP_V2, r.version);
    const embed_word whole = protocore_ntrip_build_method_response(out, EMBED_SIZEOF(out), r.version);
    TEST_ASSERT_TRUE(whole > 0u);
    TEST_ASSERT_EQUAL_STRING("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\n"
                             "Connection: close\r\n\r\n",
                             out);
    TEST_ASSERT_EQUAL_UINT(0u, protocore_ntrip_build_method_response(out, whole, r.version));
    TEST_ASSERT_TRUE(protocore_ntrip_build_method_response(out, EMBED_SIZEOF(out), NTRIP_V1) > 0u);
    TEST_ASSERT_EQUAL_STRING("ERROR - Bad Request\r\n", out);
}

// The white space at the end of a line is no part of the credentials.
void test_rfc9110_s5_5_white_space_behind_the_credentials(void)
{
    NtripRequest r;
    TEST_ASSERT_TRUE(req("GET /B HTTP/1.1\r\nAuthorization: Basic QWxh \t\r\n\r\n", &r));
    TEST_ASSERT_EQUAL_UINT16(4u, r.auth_b64_len);
    TEST_ASSERT_EQUAL_MEMORY("QWxh", r.auth_b64, 4u);
}
