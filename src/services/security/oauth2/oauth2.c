// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file oauth2.c
 * @brief OAuth 2.0 token-endpoint client (RFC 6749): the two grant bodies and the token response.
 *
 * The bodies are `application/x-www-form-urlencoded` per RFC 6749 Appendix B, percent-encoded per
 * RFC 3986 sec 2.1 over the unreserved set of sec 2.3. RFC 6749 sec 4.1.3 carries grant_type=
 * authorization_code, sec 6 carries grant_type=refresh_token, and the reply is read as the sec 5.1
 * parameters. No heap, no stdlib.
 */

#include "services/security/oauth2/oauth2.h"
#include "memoria_operor/memoria_operor.h" // memor.cpy: the reply into the module's own buffer
#include "server/core/worker/worker.h"     // The persistent end that holds the key material of this module.
#include "shared/hex/hex.h"                // Hex.digit: the two digits of a percent-encoded octet
#include "verba_scribo/verba_scribo.h"     // Sb: the bounded builder the body is written with

#if PROTOCORE_ENABLE_OAUTH2

#include "network_drivers/presentation/codec/json/json.h"

EMBED_BEGIN_DECLS

#if PROTOCORE_ENABLE_HTTP_CLIENT
#include "services/net/http_client/http_client.h"

/**
 * @brief The exchange buffers this module owns, all BSS.
 *
 * @var Oauth2Storage::body  the RFC 6749 Appendix B body a request is built into
 * @var Oauth2Storage::resp  the token-endpoint reply, NUL-terminated for the JSON reader
 */
struct Oauth2Storage
{
    char body[PROTOCORE_OAUTH2_BODY_BUF];
    char resp[PROTOCORE_OAUTH2_RESP_BUF];
};
#endif // PROTOCORE_ENABLE_HTTP_CLIENT

#if PROTOCORE_ENABLE_HTTP_CLIENT
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define OAUTH2_OFF_CTX 0u
EMBED_STATIC_ASSERT(OAUTH2_OFF_CTX + EMBED_SIZEOF(struct Oauth2Storage) <= PROTOCORE_OAUTH2_BORROW,
                    "PROTOCORE_OAUTH2_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define OAUTH2_CTX(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct Oauth2Storage *)(const void *)((w) + OAUTH2_OFF_CTX),                          \
        default: (struct Oauth2Storage *)(void *)((w) + OAUTH2_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_OAUTH2_BORROW persistent bytes
} Oauth2OwnCtx;
static Oauth2OwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(oauth2_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_OAUTH2_BORROW));
LocusCarcerum(oauth2_span_site, MMGR_MAXIMUM_SECURITY(oauth2_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_oauth2_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow =
            (embed_u8 *)protocore_secure_persist_from(&oauth2_span_site.oauth2_span_cells, PROTOCORE_OAUTH2_BORROW);
    }
    return s_own.borrow;
}

#endif

// The unreserved set of RFC 3986 sec 2.3: ALPHA / DIGIT / "-" / "." / "_" / "~".
static embed_bool unreserved(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
           c == '_' || c == '~';
}

// Append one form value: an unreserved octet passes, every other one becomes "%" HEXDIG HEXDIG in
// the uppercase digits RFC 3986 sec 2.1 asks a producer for.
static embed_word put_form_value(const embed_u8 *work, char *out, embed_word cap, embed_word at, const char *s)
{
    for (; *s; s++)
    {
        const unsigned char c = (unsigned char)*s;
        if (unreserved((char)c))
        {
            at = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = cap, .at = at, .ch = (char)c);
            continue;
        }
        at = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = cap, .at = at, .ch = '%');
        HexV.args.upper = EMBED_TRUE;
        HexV.args.nibble = (embed_u8)(c >> 4);
        Hex.digit(work);
        at = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = cap, .at = at, .ch = HexV.ch);
        HexV.args.nibble = (embed_u8)(c & 0x0Fu);
        Hex.digit(work);
        at = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = cap, .at = at, .ch = HexV.ch);
    }
    return at;
}

// Append "&<name>=<encoded value>": one more parameter of the form body.
static embed_word put_param(const embed_u8 *work, char *out, embed_word cap, embed_word at, const char *name,
                            const char *value)
{
    at = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = cap, .at = at, .ch = '&');
    at = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = at, .text = name);
    at = EMBED_CALL(verba_littera.ch, VerbaLitteraCfg, .out = out, .cap = cap, .at = at, .ch = '=');
    return put_form_value(work, out, cap, at, value);
}

// RFC 6749 sec 4.1.3: grant_type=authorization_code, code, redirect_uri, client_id, the sec 2.3.1
// client password where the client authenticates, and the RFC 7636 sec 4.5 code_verifier where it
// does not. i32 takes the encoded length, or 0 when the body did not fit.
void protocore_oauth2_build_code_request(const embed_u8 *work)
{
    (void)work;
    Oauth2V.i32 = 0;
    if (!Oauth2V.code_grant.code || !Oauth2V.code_grant.redirect_uri || !Oauth2V.client.client_id ||
        !Oauth2V.request.out || Oauth2V.request.cap == 0)
    {
        return;
    }
    char *const b_out = Oauth2V.request.out;
    const embed_word b_cap = Oauth2V.request.cap;
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = b_out, .cap = b_cap, .at = b,
                   .text = "grant_type=authorization_code");
    b = put_param(work, b_out, b_cap, b, "code", Oauth2V.code_grant.code);
    b = put_param(work, b_out, b_cap, b, "redirect_uri", Oauth2V.code_grant.redirect_uri);
    b = put_param(work, b_out, b_cap, b, "client_id", Oauth2V.client.client_id);
    if (Oauth2V.client.client_secret)
    {
        b = put_param(work, b_out, b_cap, b, "client_secret", Oauth2V.client.client_secret);
    }
    if (Oauth2V.code_grant.code_verifier)
    {
        b = put_param(work, b_out, b_cap, b, "code_verifier", Oauth2V.code_grant.code_verifier);
    }
    Oauth2V.i32 = (embed_i32)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = b_out, .cap = b_cap, .at = b);
}

// RFC 6749 sec 6: grant_type=refresh_token, refresh_token, client_id, and the sec 2.3.1 client
// password where the client authenticates. i32 takes the encoded length, or 0 when it did not fit.
void protocore_oauth2_build_refresh_request(const embed_u8 *work)
{
    (void)work;
    Oauth2V.i32 = 0;
    if (!Oauth2V.refresh_grant.refresh_token || !Oauth2V.client.client_id || !Oauth2V.request.out ||
        Oauth2V.request.cap == 0)
    {
        return;
    }
    char *const b_out = Oauth2V.request.out;
    const embed_word b_cap = Oauth2V.request.cap;
    embed_word b = 0;
    b = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = b_out, .cap = b_cap, .at = b,
                   .text = "grant_type=refresh_token");
    b = put_param(work, b_out, b_cap, b, "refresh_token", Oauth2V.refresh_grant.refresh_token);
    b = put_param(work, b_out, b_cap, b, "client_id", Oauth2V.client.client_id);
    if (Oauth2V.client.client_secret)
    {
        b = put_param(work, b_out, b_cap, b, "client_secret", Oauth2V.client.client_secret);
    }
    Oauth2V.i32 = (embed_i32)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = b_out, .cap = b_cap, .at = b);
}

// RFC 6749 sec 5.1: read access_token, token_type, expires_in and refresh_token out of the reply,
// plus the OpenID Connect id_token where the provider sends one. ok stays false when access_token is
// absent, which is the shape of the sec 5.2 error object.
void protocore_oauth2_parse_token_response(const embed_u8 *work)
{
    (void)work;
    Oauth2V.ok = EMBED_FALSE;
    const char *json = Oauth2V.response.json;
    Oauth2Tokens *t = Oauth2V.response.tokens;
    if (!json || !t)
    {
        return;
    }
    t->access_token[0] = '\0';
    t->id_token[0] = '\0';
    t->refresh_token[0] = '\0';
    t->token_type[0] = '\0';
    t->expires_in = 0;

    JsonV.get_str_args.json = json;
    JsonV.get_str_args.key = "access_token";
    JsonV.get_str_args.out = t->access_token;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(t->access_token);
    Json.get_str(work);
    if (!JsonV.ok)
    {
        return;
    }
    JsonV.get_str_args.json = json;
    JsonV.get_str_args.key = "id_token";
    JsonV.get_str_args.out = t->id_token;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(t->id_token);
    Json.get_str(work);
    JsonV.get_str_args.json = json;
    JsonV.get_str_args.key = "refresh_token";
    JsonV.get_str_args.out = t->refresh_token;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(t->refresh_token);
    Json.get_str(work);
    JsonV.get_str_args.json = json;
    JsonV.get_str_args.key = "token_type";
    JsonV.get_str_args.out = t->token_type;
    JsonV.get_str_args.out_cap = EMBED_SIZEOF(t->token_type);
    Json.get_str(work);
    long e = 0;
    JsonV.get_int_args.json = json;
    JsonV.get_int_args.key = "expires_in";
    JsonV.get_int_args.out = &e;
    Json.get_int(work);
    if (JsonV.ok)
    {
        t->expires_in = e;
    }
    Oauth2V.ok = EMBED_TRUE;
}

#if PROTOCORE_ENABLE_HTTP_CLIENT

// POST the body already built into the store to request.token_endpoint (RFC 6749 sec 3.2), copy the
// reply in, and parse it. i32 takes the HTTP status on a sec 5.1 response, the provider's 4xx on a
// sec 5.2 error object, and a negative Oauth2Result where the exchange never got that far. Without a
// net stack HttpClient.post reports HTTP_CLIENT_ERR_CONNECT, which lands on ERR_TRANSPORT.
static void post_and_parse(embed_u8 *work, int body_len)
{
    if (body_len <= 0)
    {
        Oauth2V.i32 = (embed_i32)PROTOCORE_OAUTH2_ERR_BUILD;
        return;
    }
    HttpClientV.target.url = Oauth2V.request.token_endpoint;
    HttpClientV.request.content_type = "application/x-www-form-urlencoded";
    HttpClientV.request.body = (const embed_u8 *)OAUTH2_CTX(work)->body;
    HttpClientV.request.body_len = (embed_word)body_len;
    // HttpClient's OWN span, not oauth2's. With a network stack this entry reaches
    // HTTP_CLIENT_CTX(work). Thus the borrow has to be the one http_client carved; without one it
    // discards the argument. The span is published unconditionally. Thus one call covers both arms,
    // and a borrow is a compile-time guarantee that is never null.
    HttpClient.post(protocore_http_client_span());
    const embed_i32 st = HttpClientV.status;
    // A response that is not whole can have the start of a token only.
    if (st <= 0 || HttpClientV.incomplete)
    {
        Oauth2V.i32 = (embed_i32)PROTOCORE_OAUTH2_ERR_TRANSPORT;
        return;
    }
    const embed_word room = EMBED_SIZEOF(OAUTH2_CTX(work)->resp) - 1;
    const embed_word k = HttpClientV.body_len < room ? HttpClientV.body_len : room;
    if (HttpClientV.body && k)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = OAUTH2_CTX(work)->resp, .src = HttpClientV.body, .bytes = k);
    }
    OAUTH2_CTX(work)->resp[k] = '\0';
    Oauth2V.response.json = OAUTH2_CTX(work)->resp;
    protocore_oauth2_parse_token_response(work);
    Oauth2V.i32 = Oauth2V.ok ? st : (st >= 400 ? st : (embed_i32)PROTOCORE_OAUTH2_ERR_RESPONSE);
}

// RFC 6749 sec 4.1.3 request, sec 4.1.4 response: the body is built into the store's own buffer. Thus
// the caller sets only the endpoint, the grant members and response.tokens.
void protocore_oauth2_exchange_code(embed_u8 *work)
{
    Oauth2V.request.out = OAUTH2_CTX(work)->body;
    Oauth2V.request.cap = EMBED_SIZEOF(OAUTH2_CTX(work)->body);
    protocore_oauth2_build_code_request(work);
    post_and_parse(work, (int)Oauth2V.i32);
}

// RFC 6749 sec 6: the same exchange presenting refresh_grant.refresh_token.
void protocore_oauth2_refresh(embed_u8 *work)
{
    Oauth2V.request.out = OAUTH2_CTX(work)->body;
    Oauth2V.request.cap = EMBED_SIZEOF(OAUTH2_CTX(work)->body);
    protocore_oauth2_build_refresh_request(work);
    post_and_parse(work, (int)Oauth2V.i32);
}

#endif // PROTOCORE_ENABLE_HTTP_CLIENT

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
Oauth2Vars Oauth2V;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OAUTH2
