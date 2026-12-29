// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file auth.c
 * @brief HTTP authentication for PC: Basic (RFC 7617) and stateless Digest
 *        (RFC 7616, SHA-256, qop=auth).
 *
 * The Basic credential check, the Digest field parser, the keyed stateless-nonce mint/verify (no
 * per-nonce server state), and the 401 challenge builder. The route dispatcher calls these when a
 * matched route carries auth.
 */

#include "cellularum_laboro/cellularum_laboro.h" // Uses cellul.len / find / starts / eq / copy.
#include "memoria_operor/memoria_operor.h" // A span scan, for the decoded credential that carries NULs (memor.chr).
#include "network_drivers/presentation/codec/base64/base64.h" // Base64.decode (Basic).
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/transport/tcp/protocol/protocol.h" // The connection entry that a challenge writes on (ConnPool).
#include "protocore.h"
#include "proximus_operor/proximus_operor.h"
#include "server/clock/clock.h"        // Uses protocore_millis() for the stateless nonce.
#include "server/core/worker/worker.h" // The credential table is key material.
#include "shared/hex/hex.h"            // Uses protocore_hex_encode/decode.
#include "shared/octets/octets.h"
#include "src/common.h"                // The compare in constant time (span.eq).
#include "src/sha256.h"                // The digests of RFC 7616 (sha256).
#include "verba_scribo/verba_scribo.h" // The frame builder (verba_scribo).

// ---------------------------------------------------------------------------
// Basic Auth helpers
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_AUTH
EMBED_BEGIN_DECLS

// Extract the value of @p key from a Digest auth header into @p out.
// Handles both quoted ("value") and token (value) forms. The match must sit on
// a field boundary (start, or after ' '/',') and be immediately followed by '='
// so "nc" does not match inside "cnonce", etc.
static embed_bool digest_field(const char *hdr, embed_word hdr_cap, const char *key, char *out, embed_word out_size)
{
    // Every step compares against `end`, and not against the capacity. A length computed as cap minus offset underflows
    // when a cursor passes the end. An unsigned underflow gives the search a bound of nearly the whole address space.
    const embed_word klen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key, .cap = 32);
    const char *const end = hdr + hdr_cap;
    const char *p = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hdr, .cap = hdr_cap, .other = key,
                               .other_cap = klen + 1u, .ci = EMBED_FALSE);

    while (p != EMBED_NULL)
    {
        const char *after = p + klen;
        if (after >= end)
        {
            return EMBED_FALSE;
        }
        embed_bool left_ok = (p == hdr) || p[-1] == ' ' || p[-1] == ',';
        if (!left_ok || *after != '=')
        {
            p = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = after, .cap = (embed_word)(end - after), .other = key,
                           .other_cap = klen + 1u, .ci = EMBED_FALSE);
            continue;
        }
        after++;
        if (after >= end)
        {
            return EMBED_FALSE;
        }
        const char *vs;
        const char *ve;
        if (*after == '"')
        {
            vs = after + 1;
            if (vs >= end)
            {
                return EMBED_FALSE;
            }
            ve = EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = vs, .cap = (embed_word)(end - vs), .other = "\"",
                            .other_cap = 2u, .ci = EMBED_FALSE);
            if (!ve)
            {
                return EMBED_FALSE;
            }
        }
        else
        {
            vs = after;
            ve = vs;
            while (ve < end && *ve && *ve != ',' && *ve != ' ')
            {
                ve++;
            }
        }
        embed_word vlen = (embed_word)(ve - vs);
        if (vlen > out_size - 1)
        {
            vlen = out_size - 1;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = vs, .size = vlen);
        out[vlen] = '\0';
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// One credential set: what a challenge announces, and what the check of a submitted credential compares against. The
// member `digest` is the scheme of the set at its registration. Thus nothing above this file has to know which of the
// two checks applies.
typedef struct
{
    char realm[MAX_AUTH_LEN];
    char user[MAX_AUTH_LEN];
    char pass[MAX_AUTH_LEN];
    embed_bool digest;
} AuthCred;

// The module's storage: the key secret and every credential set. The module borrows it from the secure pool, and does
// not declare it. These are the bytes that an attacker wants, and that pool wipes on release. One table serves every
// route. Thus a route entry carries an id, and not a copy of the credential.
struct AuthStorage
{
    embed_u8 digest_secret[16]; ///< the Digest key secret; never leaves this file
    AuthCred cred[MAX_ROUTES];  ///< every credential set, indexed by the id a route carries
    embed_u8 count;             ///< the count of recorded rows
};

// The caller's borrow, split: the credential table, then the bytes SHA-256 runs out of. The table persists between
// calls and the hash scratch does not. Thus they are two regions of one span, and not two borrows. The span is the
// worst case over everything that an entry here reaches, taken once.
#define AUTH_OFF_TABLE 0u
#define AUTH_OFF_SHA                                                                                                   \
    (AUTH_OFF_TABLE + ((EMBED_SIZEOF(struct AuthStorage) + IDEMIP_ALIGN - 1u) / IDEMIP_ALIGN * IDEMIP_ALIGN))
EMBED_STATIC_ASSERT(AUTH_OFF_SHA + IDEMIP_SHA256_STREAM_BYTES <= PROTOCORE_HTTP_AUTH_BORROW,
                    "PROTOCORE_HTTP_AUTH_BORROW must cover the credential table and the digest behind it: raise"
                    " it in protocore_config.h, which sums it into its arena");

// The regions, at their offsets in the caller's borrow.
#define AUTH_TABLE(w)                                                                                                  \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct AuthStorage *)(const void *)((w) + AUTH_OFF_TABLE),                            \
        default: (struct AuthStorage *)(void *)((w) + AUTH_OFF_TABLE))
#define AUTH_SHA(w) ((w) + AUTH_OFF_SHA)

// The SHA-256 digest of @p data, in the region of the digest.
static const embed_u8 *sha256_of(embed_u8 *work, const embed_u8 *data, embed_word len)
{
    sha256.begin(AUTH_SHA(work));
    sha256.take(AUTH_SHA(work), data, len);
    return sha256.finish(AUTH_SHA(work));
}

// One-shot SHA-256 of @p data, written as 64 lowercase hex chars + NUL. Takes the module span: the
// hash runs on its own region of it.
static void sha256_hex(embed_u8 *work, const embed_u8 *data, embed_word len, char out[65])
{
    HexV.io.in = sha256_of(work, data, len);
    HexV.io.n = IDEMIP_SHA256_LEN;
    HexV.io.out = out;
    HexV.args.upper = EMBED_FALSE;
    Hex.encode(protocore_http_auth_span());
}

// The one owned instance, private to this TU: the pointer to the bytes taken for the table.
static embed_u8 *s_span;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(http_auth_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HTTP_AUTH_BORROW));
LocusCarcerum(http_auth_span_site, MMGR_MAXIMUM_SECURITY(http_auth_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow. Registration, the rekey
// and every request read one table. Thus the bytes are the module's and not any one caller's. Taken from the persistent
// end, which no mark walks and no release reclaims, and it comes back zeroed.
embed_u8 *protocore_http_auth_span(void)
{
    if (s_span == EMBED_NULL)
    {
        s_span = (embed_u8 *)protocore_secure_persist_from(&http_auth_span_site.http_auth_span_cells,
                                                           PROTOCORE_HTTP_AUTH_BORROW);
    }
    return s_span;
}

// The set that ns->id names, or EMBED_NULL when it names nothing. That is an unregistered id, or a pool with no bytes
// for the borrow. Every caller fails closed on EMBED_NULL.
static const AuthCred *cred_at(embed_u8 *work, embed_u8 id)
{
    const struct AuthStorage *a = AUTH_TABLE(work);
    if (id >= a->count)
    {
        return EMBED_NULL;
    }
    return &a->cred[id];
}

// Record one credential set and return the id that names it, or PROTOCORE_AUTH_NONE when the table is full.
// Registration runs at setup. Thus there is no release path, and the module offers none.
void protocore_auth_add(embed_u8 *work)
{
    struct AuthStorage *a = AUTH_TABLE(work);
    if (a->count >= MAX_ROUTES)
    {
        AuthV.u8 = PROTOCORE_AUTH_NONE;
        return;
    }
    AuthCred *c = &a->cred[a->count];
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = c->realm, .src = AuthV.cred.realm, .cap = MAX_AUTH_LEN);
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = c->user, .src = AuthV.cred.user, .cap = MAX_AUTH_LEN);
    (void)EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = c->pass, .src = AuthV.cred.pass, .cap = MAX_AUTH_LEN);
    c->digest = AuthV.cred.digest;
    AuthV.u8 = a->count++;
}

void protocore_auth_rekey(embed_u8 *work)
{
    struct AuthStorage *a = AUTH_TABLE(work);
    // Seed a 128-bit key secret from the hardware CSPRNG: protocore_platform_rand_u32() on ESP32, and a non-crypto mock
    // on native test builds. SHA-256 folds it with a counter + millis(). Thus even a weak host RNG gives distinct
    // values across calls. The secret is the key of every timestamped nonce that this server issues. It lives only in
    // the secure pool, and never goes on the wire.
    static embed_u32 counter = 0;
    counter++;
    embed_u8 seed[24];
    for (int i = 0; i < 4; i++)
    {
        embed_u32 r = protocore_platform_rand_u32();
        EMBED_CALL(proxim.put32, ProximusCfg, .dst = seed + i * 4, .val = r);
    }
    embed_u32 c = counter;
    embed_u32 t = (embed_u32)Clock.ms;
    EMBED_CALL(proxim.put32, ProximusCfg, .dst = seed + 16, .val = c);
    EMBED_CALL(proxim.put32, ProximusCfg, .dst = seed + 20, .val = t);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = a->digest_secret, .at = sha256_of(work, seed, EMBED_SIZEOF(seed)),
               .size = EMBED_SIZEOF(a->digest_secret)); // first 128 bits
}

// Stateless Digest nonce (RFC 7616 3.3): "<issue_ms_hex>.<mac_hex>", where the MAC is SHA-256(secret || issue_ms)
// truncated to 128 bits. The server keeps no per-nonce state. It computes the MAC again to authenticate a returned
// nonce, and reads the issue time in it to get its age. Thus the scheme is safe under the worker model, where workers
// share nothing. The begin() call sets the secret once, and it is read-only after that.
static embed_u32 digest_nonce_mac(embed_u8 *work, const embed_u8 *secret, embed_u32 issue, char *mac_hex)
{
    embed_u8 material[20];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = material, .at = secret, .size = 16);
    EMBED_CALL(proxim.put32, ProximusCfg, .dst = material + 16,
               .val = issue); // endian-symmetric: minted and verified the same way
    HexV.io.in = sha256_of(work, material, EMBED_SIZEOF(material));
    HexV.io.n = 16;
    HexV.io.out = mac_hex;
    HexV.args.upper = EMBED_FALSE;
    Hex.encode(protocore_http_auth_span()); // 16 bytes -> 32 hex chars + NUL
    return issue;
}

void protocore_auth_mint_nonce(embed_u8 *work)
{
    char *out = AuthV.nonce_args.out;
    const embed_word cap = AuthV.nonce_args.cap;
    embed_u32 issue = Clock.ms;
    char issue_hex[9];
    HexV.io.in = (const embed_u8 *)&issue;
    HexV.io.n = 4;
    HexV.io.out = issue_hex;
    HexV.args.upper = EMBED_FALSE;
    Hex.encode(work); // 4 bytes -> 8 hex chars
    char mac_hex[33];
    digest_nonce_mac(work, AUTH_TABLE(work)->digest_secret, issue, mac_hex);
    embed_word sb_out = 0;
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = issue_hex);
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = ".");
    sb_out = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = out, .cap = cap, .at = sb_out, .text = mac_hex);
    if (EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = out, .cap = cap, .at = sb_out) == 0)
    {
        out[0] = '\0';
    }
}

void protocore_auth_verify_nonce(embed_u8 *work)
{
    const char *nonce = AuthV.nonce_args.nonce;
    AuthV.expired = EMBED_FALSE;
    AuthV.ok = EMBED_FALSE;
    // Expected shape: 8 hex (issue) + '.' + 32 hex (MAC).
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = nonce, .cap = 42) != 8 + 1 + 32 || nonce[8] != '.')
    {
        return;
    }
    embed_u32 issue;
    HexV.io.text = nonce;
    HexV.io.n = 8;
    HexV.io.bytes = (embed_u8 *)&issue;
    HexV.io.cap = 4;
    Hex.decode(work);
    if (HexV.i32 != 4)
    {
        return;
    }
    char mac_hex[33];
    digest_nonce_mac(work, AUTH_TABLE(work)->digest_secret, issue, mac_hex);
    // Constant-time compare of the 32 MAC hex chars: a forged nonce never reveals
    // how many leading characters matched.
    const char *got = nonce + 9;
    embed_u8 diff = 0;
    for (int i = 0; i < 32; i++)
    {
        diff |= (embed_u8)(mac_hex[i] ^ got[i]);
    }
    if (diff != 0)
    {
        return; // not a nonce this server minted
    }
    embed_u32 age = Clock.ms - issue; // unsigned: tolerant of the 32-bit millis wrap
    AuthV.expired = (age > PROTOCORE_DIGEST_NONCE_LIFETIME_MS);
    AuthV.ok = EMBED_TRUE;
}

void protocore_auth_challenge(embed_u8 *work)
{
    const embed_u8 slot_id = AuthV.slot;
    const embed_bool stale = AuthV.nonce_args.stale;
    const AuthCred *c = cred_at(work, AuthV.id);
    if (c == EMBED_NULL)
    {
        HttpConnV.slot = slot_id;
        HttpConn.reset(protocore_http_conn_span());
        return;
    }
    if (!protocore_resp_open(slot_id))
    {
        return;
    }

    // Sized for the worst-case Digest challenge without truncation: the fixed field text (~76) + a
    // max-length `realm` (MAX_AUTH_LEN-1) + the fixed 41-char nonce ("8hex.32hex") + ", stale=true" (12)
    // + NUL is ~161 bytes; MAX_AUTH_LEN + 160 clears that with margin. (A truncated WWW-Authenticate
    // would be a malformed challenge that breaks Digest auth - a real, if narrow, defect.)
    char challenge[MAX_AUTH_LEN + 160];
    EMBED_STATIC_ASSERT(EMBED_SIZEOF("WWW-Authenticate: Digest realm=\"") + (MAX_AUTH_LEN - 1u) +
                                EMBED_SIZEOF("\", qop=\"auth\", algorithm=SHA-256, nonce=\"") + 41u +
                                EMBED_SIZEOF("\", stale=true\r\n") <=
                            EMBED_SIZEOF(challenge),
                        "a challenge must fit with the longest realm");
    if (c->digest)
    {
        char nonce[48];
        AuthV.nonce_args.out = nonce;
        AuthV.nonce_args.cap = EMBED_SIZEOF(nonce);
        protocore_auth_mint_nonce(work); // a fresh, timestamped nonce per challenge
        embed_word sb_challenge = 0;
        sb_challenge = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                  .at = sb_challenge, .text = "WWW-Authenticate: Digest realm=\"");
        sb_challenge = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                  .at = sb_challenge, .text = c->realm);
        sb_challenge = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                  .at = sb_challenge, .text = "\", qop=\"auth\", algorithm=SHA-256, nonce=\"");
        sb_challenge = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                  .at = sb_challenge, .text = nonce);
        sb_challenge = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                  .at = sb_challenge, .text = "\"");
        sb_challenge = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                  .at = sb_challenge, .text = stale ? ", stale=true" : "");
        sb_challenge = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                  .at = sb_challenge, .text = "\r\n");
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                         .at = sb_challenge);
    }
    else
    {
        embed_word sb_challenge2 = 0;
        sb_challenge2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                   .at = sb_challenge2, .text = "WWW-Authenticate: Basic realm=\"");
        sb_challenge2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                   .at = sb_challenge2, .text = c->realm);
        sb_challenge2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                                   .at = sb_challenge2, .text = "\"\r\n");
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = challenge, .cap = EMBED_SIZEOF(challenge),
                         .at = sb_challenge2);
    }

    embed_bool keep;
    const char *cl = protocore_resp_conn_hdr(slot_id, &keep);

    static const char body[] = "Unauthorized";
    char header[RESP_HDR_BUF_SIZE];
    embed_word sb_header = 0;
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "HTTP/1.1 401 Unauthorized\r\n");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = challenge);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "Content-Type: text/plain\r\nContent-Length: ");
    sb_header = EMBED_CALL(verba_numerus.i64, VerbaNumerusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .sval = (embed_i64)((int)(EMBED_SIZEOF(body) - 1)));
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "\r\n");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = protocore_resp_cors_enabled() ? protocore_resp_cors_header() : "");
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = cl);
    sb_header = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = header, .cap = EMBED_SIZEOF(header),
                           .at = sb_header, .text = "\r\n");
    int hlen =
        (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = header, .cap = EMBED_SIZEOF(header), .at = sb_header);
    if (hlen == 0)
    {
        protocore_resp_head_refuse(slot_id);
        return;
    }

    // The last send also flushes. Thus the challenge leaves with or without a body after the header.
    HttpV.slot = slot_id;
    Http.req_is_head(protocore_http_span());
    const embed_bool head_only = HttpV.ok;
    embed_bool sent = protocore_resp_head(slot_id, header, (embed_word)hlen, head_only);
    if (sent && !head_only)
    {
        sent = protocore_resp_body(slot_id, body, EMBED_SIZEOF(body) - 1u, EMBED_TRUE);
    }

    protocore_resp_end(slot_id, 401, (int)(EMBED_SIZEOF(body) - 1), (embed_bool)(keep && sent),
                       /*pre_flushed=*/EMBED_TRUE);
}

static embed_bool check_basic(embed_u8 slot_id, HttpReq *req, const AuthCred *c)
{
    (void)slot_id;
    const char *http_parser_text = HttpParser.get_header(protocore_http_parser_span(), req, "Authorization");
    const char *auth_hdr = http_parser_text;
    if (!auth_hdr || !EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = auth_hdr, .other = "Basic ",
                                 .cap = EMBED_SIZEOF("Basic "), .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }

    embed_u8 decoded[MAX_AUTH_LEN * 2 + 2];
    // Bound the write to leave room for the null terminator at decoded[n]. An over-long Authorization value fails the
    // decode, and does not overrun.
    Base64V.decode_args.src = auth_hdr + 6;
    Base64V.decode_args.dst = decoded;
    Base64V.decode_args.dst_cap = EMBED_SIZEOF(decoded) - 1;
    Base64.decode(protocore_http_auth_span());
    embed_word n = Base64V.n;
    if (n == 0)
    {
        return EMBED_FALSE;
    }
    decoded[n] = '\0';

    const char *colon = (const char *)protocore_octet_find(decoded, n, ':');
    if (!colon)
    {
        return EMBED_FALSE;
    }

    embed_word ulen = (embed_word)(colon - (const char *)decoded);
    const char *pass = colon + 1;
    embed_word plen = n - (embed_word)(pass - (const char *)decoded); // real password byte length (may hold NULs)

    // Length-bounded, constant-time compare of BOTH fields (never strcmp). An embedded NUL in the decoded credential
    // must not truncate the submitted password ("pass\0junk" must not equal "pass"). The byte compare must run to
    // completion. Thus it does not leak how many leading bytes matched.
    embed_bool user_ok = (ulen == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = c->user, .cap = MAX_AUTH_LEN)) &&
                         span.eq(decoded, (const embed_u8 *)c->user, ulen); // the octets of the text
    embed_bool pass_ok = (plen == EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = c->pass, .cap = MAX_AUTH_LEN)) &&
                         span.eq((const embed_u8 *)pass, (const embed_u8 *)c->pass, plen); // the octets of the texts
    return user_ok && pass_ok;
}

// Validate an Authorization: Digest header (RFC 7616, SHA-256, qop=auth). HA1 = `SHA256(user:realm:pass)`, HA2 =
// `SHA256(method:uri)`, response = `SHA256(HA1:nonce:nc:cnonce:qop:HA2)`.
static embed_bool check_digest(embed_u8 *work, embed_u8 slot_id, HttpReq *req, const AuthCred *c, embed_bool *stale)
{
    (void)slot_id;
    // Use the full-length Authorization capture. MAX_VAL_LEN caps the scratch header value, which is far shorter than a
    // Digest header.
    const char *hdr = req->authorization;
    if (!EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = hdr, .other = "Digest ", .cap = EMBED_SIZEOF("Digest "),
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    const char *d = hdr + 7;
    const embed_word dcap = PROTOCORE_AUTH_HDR_CAP - 7u;

    char username[MAX_AUTH_LEN];
    char nonce[48];
    char uri[MAX_PATH_LEN + MAX_QUERY_LEN + 2];
    char qop[16];
    char nc[16];
    char cnonce[64];
    char response[80];

    if (!digest_field(d, dcap, "username", username, EMBED_SIZEOF(username)) ||
        !digest_field(d, dcap, "nonce", nonce, EMBED_SIZEOF(nonce)) ||
        !digest_field(d, dcap, "uri", uri, EMBED_SIZEOF(uri)) ||
        !digest_field(d, dcap, "qop", qop, EMBED_SIZEOF(qop)) || !digest_field(d, dcap, "nc", nc, EMBED_SIZEOF(nc)) ||
        !digest_field(d, dcap, "cnonce", cnonce, EMBED_SIZEOF(cnonce)) ||
        !digest_field(d, dcap, "response", response, EMBED_SIZEOF(response)))
    {
        return EMBED_FALSE;
    }

    // Identity + challenge binding must match before any hashing.
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = username, .other = c->user, .cap = EMBED_SIZEOF(username),
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    // The nonce must come from this server (authentic MAC). A stale (expired) nonce is still authentic. Thus the check
    // below finishes, and the caller reissues with stale=true and does not refuse outright (RFC 7616 3.3).
    AuthV.nonce_args.nonce = nonce;
    protocore_auth_verify_nonce(work);
    const embed_bool nonce_expired = AuthV.expired;
    if (!AuthV.ok)
    {
        return EMBED_FALSE;
    }
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = qop, .other = "auth", .cap = EMBED_SIZEOF("auth"),
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }

    // RFC 7616 3.4: the resource that the "uri" parameter names MUST be the same as the request target. If not, an
    // attacker can capture a Digest response for one route. The attacker can then replay it against another route under
    // the same `realm` and nonce.
    char target[MAX_PATH_LEN + MAX_QUERY_LEN + 2];
    EMBED_STATIC_ASSERT(EMBED_SIZEOF(req->path) + EMBED_SIZEOF(req->query) <= EMBED_SIZEOF(target),
                        "a target must fit with the longest path and the longest query");
    if (req->query[0])
    {
        embed_word sb_target = 0;
        sb_target = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = target, .cap = EMBED_SIZEOF(target),
                               .at = sb_target, .text = req->path);
        sb_target = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = target, .cap = EMBED_SIZEOF(target),
                               .at = sb_target, .text = "?");
        sb_target = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = target, .cap = EMBED_SIZEOF(target),
                               .at = sb_target, .text = req->query);
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = target, .cap = EMBED_SIZEOF(target),
                         .at = sb_target);
    }
    else
    {
        embed_word sb_target2 = 0;
        sb_target2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = target, .cap = EMBED_SIZEOF(target),
                                .at = sb_target2, .text = req->path);
        (void)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = target, .cap = EMBED_SIZEOF(target),
                         .at = sb_target2);
    }
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = uri, .other = target, .cap = EMBED_SIZEOF(uri),
                    .ci = EMBED_FALSE))
    {
        return EMBED_FALSE;
    }

    char tmp[3 * MAX_AUTH_LEN + 4];
    char ha1[65];
    char ha2[65];
    char expected[65];

    embed_word sb_tmp = 0;
    sb_tmp = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb_tmp,
                        .text = c->user);
    sb_tmp =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb_tmp, .text = ":");
    sb_tmp = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb_tmp,
                        .text = c->realm);
    sb_tmp =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb_tmp, .text = ":");
    sb_tmp = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb_tmp,
                        .text = c->pass);
    int n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = tmp, .cap = EMBED_SIZEOF(tmp), .at = sb_tmp);
    sha256_hex(work, (const embed_u8 *)tmp, (embed_word)n, ha1);

    char tmp2[EMBED_SIZEOF(uri) + 16];
    embed_word sb_tmp2 = 0;
    sb_tmp2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp2, .cap = EMBED_SIZEOF(tmp2), .at = sb_tmp2,
                         .text = req->method);
    sb_tmp2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp2, .cap = EMBED_SIZEOF(tmp2), .at = sb_tmp2,
                         .text = ":");
    sb_tmp2 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp2, .cap = EMBED_SIZEOF(tmp2), .at = sb_tmp2,
                         .text = uri);
    n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = tmp2, .cap = EMBED_SIZEOF(tmp2), .at = sb_tmp2);
    sha256_hex(work, (const embed_u8 *)tmp2, (embed_word)n, ha2);

    char tmp3[65 + 48 + 16 + 64 + 8 + 65 + 8];
    embed_word sb_tmp3 = 0;
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = ha1);
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = ":");
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = nonce);
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = ":");
    sb_tmp3 =
        EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3, .text = nc);
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = ":");
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = cnonce);
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = ":");
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = qop);
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = ":");
    sb_tmp3 = EMBED_CALL(verba_textus.put, VerbaTextusCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3,
                         .text = ha2);
    n = (int)EMBED_CALL(verba_finis.finish, VerbaFinisCfg, .out = tmp3, .cap = EMBED_SIZEOF(tmp3), .at = sb_tmp3);
    sha256_hex(work, (const embed_u8 *)tmp3, (embed_word)n, expected);

    // RFC 7616 sec 3.4.1: the response is the digest in lower-case hexadecimal. It is an authentication tag. Thus the
    // compare reads each character, and its time does not show the first one that differs.
    const embed_word tag_len = EMBED_SIZEOF(expected) - 1u;
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = response, .cap = EMBED_SIZEOF(response)) != tag_len ||
        !span.eq((const embed_u8 *)expected, (const embed_u8 *)response, tag_len)) // the octets of the texts
    {
        return EMBED_FALSE; // wrong credentials - leave *stale untouched (no transparent retry)
    }
    if (nonce_expired)
    {
        // Correct credentials but an aged nonce: signal a transparent retry. The client then computes again against a
        // fresh challenge, and does not ask the user again.
        *stale = EMBED_TRUE;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// The scheme belongs to the credential. Thus the caller states which credential set applies and
// nothing above this file has to know whether that set is Basic or Digest.
void protocore_auth_check(embed_u8 *work)
{
    const AuthCred *c = cred_at(work, AuthV.id);
    if (c == EMBED_NULL)
    {
        AuthV.ok = EMBED_FALSE;
        return;
    }
    if (c->digest)
    {
        AuthV.ok = check_digest(work, AuthV.slot, AuthV.req, c, &AuthV.nonce_args.stale);
        return;
    }
    AuthV.ok = check_basic(AuthV.slot, AuthV.req, c);
}

// The count is the table, and the hand-out of a row wipes it. Thus nothing below the count can carry a previous
// tenant's credential, and there is nothing to wipe here. The key secret survives. It belongs to the server and not to
// a route, and rekey() replaces it.
void protocore_auth_reset(embed_u8 *work)
{
    AUTH_TABLE(work)->count = 0;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
AuthVars AuthV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_AUTH
