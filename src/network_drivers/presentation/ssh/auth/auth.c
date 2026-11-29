// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file auth.c
 * @brief RFC 4252 user authentication: service request, publickey, password, keyboard-interactive.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

#include "cellularum_laboro/cellularum_laboro.h" // The bounded string compare of the wire fields (cellul.eq()).
#include "crypto/asymmetric/ecdsa/ecdsa.h"       // Ecdsa (ecdsa-sha2-nistp256).
#include "crypto/asymmetric/ed25519/ed25519.h"   // Ed25519 (ssh-ed25519 client keys).
#include "endian/endian.h"                       // The single source of wire integers (endian.wr32be()).
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/connection/connection.h"         // ssh_connection_dispatch()
#include "network_drivers/presentation/ssh/network/network.h"               // SshNetwork.emit()
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"     // Rsa, PROTOCORE_RSA_KEY_BYTES
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // ssh_sess[], SshPhase
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // protocore_ssh_read_string_at() - the RFC 4251 sec 5 string reader
#include "server/clock/clock.h"                                // protocore_millis(): the password-change cooldown clock
#include "server/core/worker/worker.h"                         // temporary_buf_alloc() for the verify buffers

#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h" // ssh_comp_on_auth_success()
#endif

// Defined below; the RFC 4252 sec 7 handler above it frames a PK_OK through this.
static int build_pk_ok(const SshAuthReq *req, uint8_t *out, size_t *out_len, size_t cap);

// Defined below; the sec 5.1 reply paths above them build through these.
void protocore_ssh_auth_build_failure(const uint8_t *work);
void protocore_ssh_auth_build_success(const uint8_t *work);

// ---------------------------------------------------------------------------
// Application password callback
// ---------------------------------------------------------------------------

// All SSH auth state, owned by one instance (internal linkage). One named owner, unreachable from
// any other translation unit.
struct SshAuthStorage
{
    // When the last change started, server-wide: a reconnect does not clear it. Thus the cooldown
    // bounds changes per box and not per connection.
    uint32_t pw_change_last_ms;
    SshPwChange pw_change[MAX_SSH_CONNS]; ///< Per-connection flight state. A poll drains OK/FAIL.
    // sec 4: the implementation SHOULD limit the count of failed authentication attempts that a client can make. Per
    // connection, counted only on a real USERAUTH_FAILURE.
    uint8_t failures[MAX_SSH_CONNS];
    // sec 4: the server SHOULD have a timeout for authentication. It disconnects if the period ends with no accepted
    // authentication. Stamped on the first poll of the connection, the pass after its accept.
    uint32_t started_ms[MAX_SSH_CONNS];
    embed_bool started[MAX_SSH_CONNS];
    // sec 5: the user name and service name of the collected state of a connection. The code checks both on every
    // request, and flushes the state when either changes.
    struct
    {
        char user[SSH_AUTH_USER_MAX];
        char service[32];
        embed_bool known; ///< false until the first USERAUTH_REQUEST of the connection names a pair
    } ident[MAX_SSH_CONNS];
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    // Per-connection keyboard-interactive exchange state. A "keyboard-interactive" USERAUTH_REQUEST arms it, and we
    // send one INFO_REQUEST. The matching INFO_RESPONSE uses it. The code keeps the user across the round-trip, because
    // the INFO_RESPONSE does not carry it.
    struct
    {
        embed_bool pending;
        char user[SSH_AUTH_USER_MAX];
    } ki[MAX_SSH_CONNS];
#endif
    SshPasswordCb pw_cb;              ///< the application password verifier (RFC 4252 sec 8)
    SshPasswordChangeCb pw_change_cb; ///< the receiver of a change request (sec 8)
    SshPubkeyCb pk_cb;                ///< the application public-key verifier (sec 7)
};

// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define SSH_AUTH_OFF_CTX 0u
static_assert(SSH_AUTH_OFF_CTX + sizeof(struct SshAuthStorage) <= PROTOCORE_SSH_AUTH_BORROW,
              "PROTOCORE_SSH_AUTH_BORROW is short of the module context - raise it in protocore_config.h, which"
              " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SSH_AUTH_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const uint8_t *: (const struct SshAuthStorage *)(const void *)((w) + SSH_AUTH_OFF_CTX),                        \
        default: (struct SshAuthStorage *)(void *)((w) + SSH_AUTH_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_SSH_AUTH_BORROW persistent bytes
} SshAuthOwnCtx;
static SshAuthOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
ParsMemoriaeInternae(ssh_auth_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_AUTH_BORROW));
LocusCarcerum(ssh_auth_span_site, MMGR_MAXIMUM_SECURITY(ssh_auth_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
uint8_t *protocore_ssh_auth_span(void)
{
    if (s_own.span == NULL)
    {
        s_own.span = (uint8_t *)protocore_secure_persist_from(&ssh_auth_span_site.ssh_auth_span_cells,
                                                              PROTOCORE_SSH_AUTH_BORROW);
    }
    return s_own.span;
}

// Count one failure for connection @p i. At the threshold, write the sec 4 DISCONNECT into @p out, and report that the
// caller must close. RFC 4250 sec 4.2.2 assigns the reason SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE to an
// authentication with no more attempts.
static embed_bool auth_failure_over_threshold(uint8_t i, mmgr_span out)
{
    if (i >= MAX_SSH_CONNS)
    {
        return EMBED_FALSE;
    }
    SSH_AUTH_CTX(protocore_ssh_auth_span())->failures[i]++;
    if (SSH_AUTH_CTX(protocore_ssh_auth_span())->failures[i] < SSH_MAX_AUTH_ATTEMPTS)
    {
        return EMBED_FALSE;
    }
    static const char desc[] = "too many authentication failures";
    size_t n = 0;
    if (ssh_pkt_build_disconnect(SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE, desc, sizeof(desc) - 1, out.buf, &n,
                                 out.cap) == 0)
    {
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = out.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span());
    }
    return EMBED_TRUE;
}

// All that one connection collected across authentication attempts: the armed keyboard-interactive exchange, and the
// deferred password change. Wiped, and not cleared, because both hold a user name.
static void auth_flush_state(uint8_t i)
{
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] = PROTOCORE_SSH_PW_CHANGE_NONE;
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].pending = EMBED_FALSE;
    mmgr_zero_buf(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user,
                  sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user));
#endif
}

// RFC 4252 sec 5: check the user and service of this request against the pair of the state of the connection. Flush
// that state when either changes.
static void auth_identity_check(uint8_t i, const char *user, const char *service)
{
    const embed_bool same =
        SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].known &&
        EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user,
                   .other = user, .cap = sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user),
                   .ci = EMBED_FALSE) &&
        EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].service,
                   .other = service, .cap = sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].service),
                   .ci = EMBED_FALSE);
    if (same)
    {
        return;
    }
    if (SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].known)
    {
        auth_flush_state(i);
    }
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user, .src = user,
               .cap = sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user));
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].service,
               .src = service, .cap = sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].service));
    SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].known = EMBED_TRUE;
}

void protocore_ssh_auth_write_publickey_request(const uint8_t *work)
{
    (void)work;
    mmgr_span *w = SshAuthV.out_args.w;
    const uint8_t *sid = SshAuthV.userauth.sid;
    const size_t sid_len = SshAuthV.userauth.sid_len;
    const char *user = SshAuthV.userauth.user;
    const char *service = SshAuthV.userauth.service;
    const char *pk_algo = SshAuthV.userauth.pk_algo;
    const uint8_t *pk_blob = SshAuthV.userauth.pk_blob;
    const size_t pk_len = SshAuthV.userauth.pk_len;
    if (sid != NULL)
    {
        protocore_ssh_wr_str(w, sid, sid_len);
    }
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = w, .byte = SSH_MSG_USERAUTH_REQUEST);
    protocore_ssh_wr_cstr(w, user);
    protocore_ssh_wr_cstr(w, service);
    protocore_ssh_wr_cstr(w, "publickey");
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = w, .byte = 1); // signature present
    protocore_ssh_wr_cstr(w, pk_algo);
    protocore_ssh_wr_str(w, pk_blob, pk_len);
}

void protocore_ssh_auth_timed_out(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshAuthV.slot;
    // Staged and invoked after the two cheap guards: as the right operand of `||` it must not run
    // when either of them already answered.
    if (i >= MAX_SSH_CONNS || SSH_AUTH_TIMEOUT_MS == 0u)
    {
        SshAuthV.ok = EMBED_FALSE;
        return;
    }
    PhaseMachineV.auth_complete_args.i = i;
    PhaseMachine.auth_complete(work);
    if (PhaseMachineV.ok)
    {
        SshAuthV.ok = EMBED_FALSE;
        return;
    }
    const uint32_t now = Clock.ms;
    if (!SSH_AUTH_CTX(protocore_ssh_auth_span())->started[i])
    {
        SSH_AUTH_CTX(protocore_ssh_auth_span())->started_ms[i] = now;
        SSH_AUTH_CTX(protocore_ssh_auth_span())->started[i] = EMBED_TRUE;
        SshAuthV.ok = EMBED_FALSE;
        return;
    }
    // Unsigned subtraction. Thus a wrap of the millisecond counter yields the true elapsed time.
    SshAuthV.ok = (now - SSH_AUTH_CTX(protocore_ssh_auth_span())->started_ms[i]) >= (uint32_t)SSH_AUTH_TIMEOUT_MS;
    return;
}

void protocore_ssh_auth_reset(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshAuthV.slot;
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    auth_flush_state(i); // the cooldown stamp survives: it is server-wide
    SSH_AUTH_CTX(protocore_ssh_auth_span())->failures[i] = 0;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->started[i] = EMBED_FALSE;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].known = EMBED_FALSE;
    mmgr_zero_buf(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user,
                  sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user));
    mmgr_zero_buf(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].service,
                  sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].service));
}

void protocore_ssh_auth_set_password_cb(const uint8_t *work)
{
    (void)work;
    SshPasswordCb cb = SshAuthV.cbs.password_cb;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb = cb;
}

void protocore_ssh_auth_set_password_change_cb(const uint8_t *work)
{
    (void)work;
    SshPasswordChangeCb cb = SshAuthV.cbs.password_change_cb;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_cb = cb;
}

void protocore_ssh_auth_set_pubkey_cb(const uint8_t *work)
{
    (void)work;
    SshPubkeyCb cb = SshAuthV.cbs.pubkey_cb;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pk_cb = cb;
}

// ---------------------------------------------------------------------------
// publickey method (RFC 4252 sec 7)
// ---------------------------------------------------------------------------

// Validate the offered key (a probe with no signature -> PK_OK), or verify the signature over string(session_id) ||
// signed_prefix. A success applies to connection i.
static int protocore_ssh_auth_handle_pubkey(uint8_t i, const SshAuthReq *req, uint8_t *out, size_t *out_len, size_t cap)
{
    // sec 7: the code checks the offered algorithm name before its key. If the server does not support an algorithm, it
    // MUST reject the request. Thus an unsupported name is a FAILURE. It is never a PK_OK with a name that this end
    // cannot then verify a signature under.
    embed_bool key_ok = ssh_pubkey_algo_supported(req->pk_algo, req->pk_blob, req->pk_blob_len) &&
                        ssh_pubkey_blob_valid(req->pk_blob, req->pk_blob_len) &&
                        SSH_AUTH_CTX(protocore_ssh_auth_span())->pk_cb &&
                        SSH_AUTH_CTX(protocore_ssh_auth_span())->pk_cb(req->user, req->pk_blob, req->pk_blob_len);
    if (!key_ok)
    {
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(protocore_ssh_auth_span());
        *out_len = SshAuthV.out_args.out_len;
        return SshAuthV.i32;
    }

    if (!req->has_signature)
    {
        return build_pk_ok(req, out, out_len, cap); // probe: ask for a signature
    }

    // The signature covers string(session_id) || signed_prefix. The session_id is the exchange hash of the first KEX:
    // 32 bytes (SHA-256 methods), or 64 (sntrup761x25519-sha512). With no completed KEX, there is no session id. A
    // signature over an empty one binds the signature to no session (RFC 4252 sec 7). Thus the code refuses the
    // signature, and does not verify it against that.
    size_t sid_len = 0;
    const uint8_t *sid = ssh_session_id(i, &sid_len);
    if (sid == NULL)
    {
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(protocore_ssh_auth_span());
        *out_len = SshAuthV.out_args.out_len;
        return SshAuthV.i32;
    }
    mmgr_span signed_data = EMBED_CALL(spat.from, SpatiumCfg,
                                       .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(
                                           SSH_PKT_BUF_SIZE + 4 + SSH_KEXHASH_MAX_LEN, protocore_plain_owner()),
                                       .cap = SSH_PKT_BUF_SIZE + 4 + SSH_KEXHASH_MAX_LEN);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = signed_data))
    {
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(protocore_ssh_auth_span());
        *out_len = SshAuthV.out_args.out_len;
        return SshAuthV.i32; // arena exhausted: fail closed
    }
    if (req->signed_prefix_len > SSH_PKT_BUF_SIZE || 4 + sid_len + req->signed_prefix_len > signed_data.cap)
    {
        protocore_plain_guard()->persistent_buf_release(signed_data.buf, protocore_plain_owner());
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(protocore_ssh_auth_span());
        *out_len = SshAuthV.out_args.out_len;
        return SshAuthV.i32;
    }
    size_t sd = 0;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = signed_data.buf + sd, .val = (uint32_t)sid_len,
               .width = MMGR_ENDIAN_32);
    sd += 4;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = signed_data.buf + sd, .src = sid, .bytes = sid_len);
    sd += sid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = signed_data.buf + sd, .src = req->signed_prefix,
               .bytes = req->signed_prefix_len);
    sd += req->signed_prefix_len;

    embed_bool sig_ok = ssh_pubkey_verify(i, req->pk_algo, req->pk_blob, req->pk_blob_len, req->signature,
                                          req->signature_len, signed_data.buf, sd);
    protocore_plain_guard()->persistent_buf_release(signed_data.buf, protocore_plain_owner());
    if (sig_ok)
    {
        PhaseMachineV.auth_done_args.i = i;
        PhaseMachine.auth_done(protocore_ssh_auth_span());
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        protocore_ssh_auth_build_success(protocore_ssh_auth_span());
        *out_len = SshAuthV.out_args.out_len;
        return SshAuthV.i32;
    }
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = cap;
    SshAuthV.partial = EMBED_FALSE;
    protocore_ssh_auth_build_failure(protocore_ssh_auth_span());
    *out_len = SshAuthV.out_args.out_len;
    return SshAuthV.i32;
}

// ---------------------------------------------------------------------------
// USERAUTH_REQUEST parse (RFC 4252 §5)
// ---------------------------------------------------------------------------

void protocore_ssh_auth_parse_request(const uint8_t *work)
{
    (void)work;
    const uint8_t *payload = SshAuthV.msg.payload;
    const size_t len = SshAuthV.msg.len;
    SshAuthReq *req = SshAuthV.req;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = req, .val = 0, .bytes = sizeof(*req));
    if (len < 1 || payload[0] != SSH_MSG_USERAUTH_REQUEST)
    {
        SshAuthV.i32 = -1;
        return;
    }

    size_t off = 1;
    if (!read_string(payload, len, &off, req->user, sizeof(req->user)))
    {
        SshAuthV.i32 = -1;
        return;
    }
    if (!read_string(payload, len, &off, req->service, sizeof(req->service)))
    {
        SshAuthV.i32 = -1;
        return;
    }
    // RFC 4252 sec 5: the service to start after auth must be one the server offers, and it sits
    // inside the signed blob. Thus a service the server never checks is one the signature does not bind.
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->service, .other = "ssh-connection",
                    .cap = sizeof(req->service), .ci = EMBED_FALSE))
    {
        SshAuthV.i32 = -1;
        return;
    }
    if (!read_string(payload, len, &off, req->method, sizeof(req->method)))
    {
        SshAuthV.i32 = -1;
        return;
    }

    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "password", .cap = sizeof(req->method),
                   .ci = EMBED_FALSE))
    {
        // boolean (FALSE = not a password change) || string password [|| string new-password]
        if (off >= len)
        {
            SshAuthV.i32 = -1;
            return;
        }
        req->is_pw_change = payload[off] != 0; // RFC 4252 sec 8: TRUE means old || new
        off++;
        if (!read_string(payload, len, &off, req->password, sizeof(req->password)))
        {
            SshAuthV.i32 = -1;
            return;
        }
        // A change request carries the new password too; the handler routes it to the change callback.
        if (req->is_pw_change && !read_string(payload, len, &off, req->new_password, sizeof(req->new_password)))
        {
            SshAuthV.i32 = -1;
            return;
        }
        req->is_password = EMBED_TRUE;
    }
    else if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "publickey",
                        .cap = sizeof(req->method), .ci = EMBED_FALSE))
    {
        // boolean has_signature || string algo || string pubkey-blob [|| string signature]
        if (off >= len)
        {
            SshAuthV.i32 = -1;
            return;
        }
        req->has_signature = payload[off++] != 0;
        if (!read_string(payload, len, &off, req->pk_algo, sizeof(req->pk_algo)))
        {
            SshAuthV.i32 = -1;
            return;
        }
        if (!protocore_ssh_read_string_at(payload, len, &off, &req->pk_blob, &req->pk_blob_len))
        {
            SshAuthV.i32 = -1;
            return;
        }

        // All parsed data so far is the data that the signature covers.
        req->signed_prefix = payload;
        req->signed_prefix_len = off;

        if (req->has_signature)
        {
            const uint8_t *sigblob;
            uint32_t sigblob_len;
            if (!protocore_ssh_read_string_at(payload, len, &off, &sigblob, &sigblob_len))
            {
                SshAuthV.i32 = -1;
                return;
            }
            // signature blob = string(sig-algo) || string(raw-signature)
            size_t so = 0;
            const uint8_t *salgo;
            uint32_t salgo_len;
            if (!protocore_ssh_read_string_at(sigblob, sigblob_len, &so, &salgo, &salgo_len))
            {
                SshAuthV.i32 = -1;
                return;
            }
            if (!protocore_ssh_read_string_at(sigblob, sigblob_len, &so, &req->signature, &req->signature_len))
            {
                SshAuthV.i32 = -1;
                return;
            }
        }
        req->is_pubkey = EMBED_TRUE;
    }
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    else if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "keyboard-interactive",
                        .cap = sizeof(req->method), .ci = EMBED_FALSE))
    {
        // RFC 4256 §3.1: string(language tag, deprecated) || string(submethods). The server ignores both, because it
        // always drives a single "Password:" prompt.
        req->is_kbdint = EMBED_TRUE;
    }
#endif
    SshAuthV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// Response builders
// ---------------------------------------------------------------------------

void protocore_ssh_auth_build_failure(const uint8_t *work)
{
    (void)work;
    uint8_t *out = SshAuthV.out_args.out;
    size_t *out_len = &SshAuthV.out_args.out_len;
    const size_t cap = SshAuthV.out_args.cap;
    const embed_bool partial = SshAuthV.partial;
    // SSH_MSG_USERAUTH_FAILURE || name-list(authentications) || boolean(partial)
#if PROTOCORE_SSH_ALLOW_PASSWORD
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    static const char methods[] = "publickey,password,keyboard-interactive";
#else
    static const char methods[] = "publickey,password";
#endif
#else
    static const char methods[] = "publickey"; // password auth disabled for hardening
#endif
    uint32_t ml = (uint32_t)(sizeof(methods) - 1);
    if (cap < 1 + 4 + ml + 1)
    {
        SshAuthV.i32 = -1;
        return;
    }
    out[0] = SSH_MSG_USERAUTH_FAILURE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 1, .val = ml, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 5, .src = methods, .bytes = ml);
    out[5 + ml] = partial ? 1 : 0;
    *out_len = 5 + ml + 1;
    SshAuthV.i32 = 0;
    return;
}

void protocore_ssh_auth_build_success(const uint8_t *work)
{
    (void)work;
    uint8_t *out = SshAuthV.out_args.out;
    size_t *out_len = &SshAuthV.out_args.out_len;
    const size_t cap = SshAuthV.out_args.cap;
    if (cap < 1)
    {
        SshAuthV.i32 = -1;
        return;
    }
    out[0] = SSH_MSG_USERAUTH_SUCCESS;
    *out_len = 1;
    SshAuthV.i32 = 0;
    return;
}

// SSH_MSG_USERAUTH_PK_OK || string(algo) || string(blob). It is the probe response that tells the client to send a
// signature for this key (RFC 4252 §7).
static int build_pk_ok(const SshAuthReq *req, uint8_t *out, size_t *out_len, size_t cap)
{
    uint32_t al = (uint32_t)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = req->pk_algo, .cap = sizeof(req->pk_algo));
    if (cap < (size_t)1 + 4 + al + 4 + req->pk_blob_len)
    {
        return -1;
    }
    size_t o = 0;
    out[o++] = SSH_MSG_USERAUTH_PK_OK;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + o, .val = al, .width = MMGR_ENDIAN_32);
    o += 4;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = req->pk_algo, .bytes = al);
    o += al;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + o, .val = req->pk_blob_len, .width = MMGR_ENDIAN_32);
    o += 4;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = req->pk_blob, .bytes = req->pk_blob_len);
    o += req->pk_blob_len;
    *out_len = o;
    return 0;
}

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
// SSH_MSG_USERAUTH_INFO_REQUEST (RFC 4256 §3.2): empty name/instruction/language, one non-echoed
// "Password: " prompt. This is the challenge-response face of password auth (a single prompt).
static int build_info_request(uint8_t *out, size_t *out_len, size_t cap)
{
    static const char prompt[] = "Password: ";
    const uint32_t pl = (uint32_t)(sizeof(prompt) - 1);
    const size_t need = 1 + 4 + 4 + 4 + 4 + 4 + pl + 1; // msg,name,instr,lang,num-prompts,prompt,echo
    if (cap < need)
    {
        return -1;
    }
    size_t o = 0;
    out[o++] = SSH_MSG_USERAUTH_INFO_REQUEST;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + o, .val = 0, .width = MMGR_ENDIAN_32); // name = ""
    o += 4;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + o, .val = 0, .width = MMGR_ENDIAN_32); // instruction = ""
    o += 4;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + o, .val = 0,
               .width = MMGR_ENDIAN_32); // language tag = "" (deprecated)
    o += 4;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + o, .val = 1, .width = MMGR_ENDIAN_32); // num-prompts = 1
    o += 4;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + o, .val = pl, .width = MMGR_ENDIAN_32);
    o += 4;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = prompt, .bytes = pl);
    o += pl;
    out[o++] = 0; // echo = FALSE (the response is a password)
    *out_len = o;
    return 0;
}
#endif

// ---------------------------------------------------------------------------
// Orchestration

void protocore_ssh_auth_handle_request(const uint8_t *work)
{
    const uint8_t i = SshAuthV.slot;
    const uint8_t *payload = SshAuthV.msg.payload;
    const size_t len = SshAuthV.msg.len;
    uint8_t *out = SshAuthV.out_args.out;
    size_t *out_len = &SshAuthV.out_args.out_len;
    const size_t cap = SshAuthV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshAuthV.i32 = -1;
        return;
    }

    SshAuthReq req;
    SshAuthV.msg.payload = payload;
    SshAuthV.msg.len = len;
    SshAuthV.req = &req;
    protocore_ssh_auth_parse_request(work);
    if (SshAuthV.i32 != 0)
    {
        SshAuthV.i32 = -1;
        return;
    }

    // sec 5: every new authentication attempt repeats the 'user name' and 'service name', and they MAY change. The
    // server MUST check them in every message. If they change, it MUST flush all collected authentication states.
    auth_identity_check(i, req.user, req.service);

    // ---- publickey method (RFC 4252 §7) ----
    if (req.is_pubkey)
    {
        SshAuthV.i32 = protocore_ssh_auth_handle_pubkey(i, &req, out, out_len, cap);
        return;
    }

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    // ---- keyboard-interactive method (RFC 4256): arm the exchange and send one "Password:" prompt.
    if (req.is_kbdint)
    {
        if (!SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb) // no verifier installed -> cannot challenge
        {
            SshAuthV.out_args.out = out;
            SshAuthV.out_args.cap = cap;
            SshAuthV.partial = EMBED_FALSE;
            protocore_ssh_auth_build_failure(work);
            *out_len = SshAuthV.out_args.out_len;
            return;
        }
        SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].pending = EMBED_TRUE;
        size_t ul = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = req.user,
                               .cap = sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user) - 1);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user, .src = req.user,
                   .bytes = ul);
        SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user[ul] = '\0';
        SshAuthV.i32 = build_info_request(out, out_len, cap);
        return;
    }
#endif

    // ---- password method (RFC 4252 §8) ----
    // A build can remove password auth, for publickey-only hardening.
#if PROTOCORE_SSH_ALLOW_PASSWORD
    // Password change (RFC 4252 sec 8). Give it to the start callback, which returns immediately. Leave the reply for
    // the poll that drains the reported outcome. The code now refuses a change still in flight, or one inside the
    // cooldown. The unsigned difference wraps with the millis clock.
    if (req.is_password && req.is_pw_change)
    {
        uint32_t now = Clock.ms;
        uint32_t elapsed = now - SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_last_ms;
        if (SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] == PROTOCORE_SSH_PW_CHANGE_NONE &&
            elapsed >= PROTOCORE_SSH_PW_CHANGE_COOLDOWN_MS &&
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_cb != NULL)
        {
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_last_ms = now;
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] = PROTOCORE_SSH_PW_CHANGE_BUSY;
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_cb(i, req.user, req.password, req.new_password);
            mmgr_zero_buf(req.password, sizeof(req.password));
            mmgr_zero_buf(req.new_password, sizeof(req.new_password));
            *out_len = 0; // the reply follows once the application reports
            SshAuthV.i32 = 0;
            return;
        }
        mmgr_zero_buf(req.password, sizeof(req.password));
        mmgr_zero_buf(req.new_password, sizeof(req.new_password));
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(work);
        *out_len = SshAuthV.out_args.out_len;
        return;
    }

    embed_bool ok = EMBED_FALSE;
    if (req.is_password)
    {
        ok = SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb != NULL &&
             SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb(req.user, req.password);
    }
#else
    embed_bool ok = EMBED_FALSE;
#endif

    // Wipe both passwords from the stack regardless of the outcome.
    mmgr_zero_buf(req.password, sizeof(req.password));
    mmgr_zero_buf(req.new_password, sizeof(req.new_password));

    if (ok)
    {
        PhaseMachineV.auth_done_args.i = i;
        PhaseMachine.auth_done(work);
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        protocore_ssh_auth_build_success(work);
        *out_len = SshAuthV.out_args.out_len;
        return;
    }
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = cap;
    SshAuthV.partial = EMBED_FALSE;
    protocore_ssh_auth_build_failure(work);
    *out_len = SshAuthV.out_args.out_len;
    return;
}

void protocore_ssh_auth_pw_change_report(const uint8_t *work)
{
    (void)work;
    const uint8_t slot = SshAuthV.slot;
    const embed_bool ok = SshAuthV.ok;
    if (slot >= MAX_SSH_CONNS ||
        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[slot] != PROTOCORE_SSH_PW_CHANGE_BUSY)
    {
        return;
    }
    if (ok)
    {
        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[slot] = PROTOCORE_SSH_PW_CHANGE_OK;
    }
    else
    {
        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[slot] = PROTOCORE_SSH_PW_CHANGE_FAIL;
    }
}

void protocore_ssh_auth_pw_change_clear(const uint8_t *work)
{
    (void)work;
    const uint8_t i = SshAuthV.slot;
    if (i < MAX_SSH_CONNS)
    {
        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] = PROTOCORE_SSH_PW_CHANGE_NONE;
    }
}

SshPwChange protocore_ssh_auth_pw_change_take(uint8_t i)
{
    if (i >= MAX_SSH_CONNS || SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] == PROTOCORE_SSH_PW_CHANGE_NONE ||
        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] == PROTOCORE_SSH_PW_CHANGE_BUSY)
    {
        return PROTOCORE_SSH_PW_CHANGE_NONE;
    }
    SshPwChange r = SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i];
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] = PROTOCORE_SSH_PW_CHANGE_NONE;
    if (r == PROTOCORE_SSH_PW_CHANGE_OK)
    {
        PhaseMachineV.auth_done_args.i = i;
        PhaseMachine.auth_done(protocore_ssh_auth_span());
    }
    return r;
}

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
void protocore_ssh_auth_handle_info_response(uint8_t *work)
{
    const uint8_t i = SshAuthV.slot;
    const uint8_t *payload = SshAuthV.msg.payload;
    const size_t len = SshAuthV.msg.len;
    uint8_t *out = SshAuthV.out_args.out;
    size_t *out_len = &SshAuthV.out_args.out_len;
    const size_t cap = SshAuthV.out_args.cap;
    if (i >= MAX_SSH_CONNS)
    {
        SshAuthV.i32 = -1;
        return;
    }
    // No armed keyboard-interactive exchange for this connection.
    if (!SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].pending)
    {
        SshAuthV.i32 = -1;
        return;
    }
    SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].pending = EMBED_FALSE; // consume the exchange regardless of outcome

    // SSH_MSG_USERAUTH_INFO_RESPONSE (RFC 4256 §3.4): byte(61) || uint32 num-responses || string[num]. We sent one
    // prompt. Thus the code expects exactly one response.
    if (len < 1 || payload[0] != SSH_MSG_USERAUTH_INFO_RESPONSE)
    {
        SshAuthV.i32 = -1;
        return;
    }
    size_t off = 1;
    if (off + 4 > len)
    {
        SshAuthV.i32 = -1;
        return;
    }
    uint32_t nr = ((uint32_t)payload[off] << 24) | ((uint32_t)payload[off + 1] << 16) |
                  ((uint32_t)payload[off + 2] << 8) | (uint32_t)payload[off + 3];
    off += 4;

    char resp[SSH_AUTH_PASS_MAX];
    embed_bool ok = EMBED_FALSE;
    if (nr == 1 && read_string(payload, len, &off, resp, sizeof(resp)))
    {
        ok = SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb &&
             SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user, resp);
    }

    // Wipe the response and the remembered user from memory regardless of outcome.
    mmgr_zero_buf(resp, sizeof(resp));
    mmgr_zero_buf(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user,
                  sizeof(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user));

    if (ok)
    {
        PhaseMachineV.auth_done_args.i = i;
        PhaseMachine.auth_done(work);
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        protocore_ssh_auth_build_success(work);
        *out_len = SshAuthV.out_args.out_len;
        return;
    }
    SshAuthV.out_args.out = out;
    SshAuthV.out_args.cap = cap;
    SshAuthV.partial = EMBED_FALSE;
    protocore_ssh_auth_build_failure(work);
    *out_len = SshAuthV.out_args.out_len;
    return;
}
#endif

// ---------------------------------------------------------------------------
// RFC 4252 - message numbers 50 to 79, and the privilege to go higher
// ---------------------------------------------------------------------------

void protocore_ssh_auth_dispatch(uint8_t *work)
{
    const uint8_t i = SshAuthV.slot;
    const uint8_t msg_type = SshAuthV.msg_type;
    const uint8_t *payload = SshAuthV.msg.payload;
    const size_t len = SshAuthV.msg.len;
    if (i >= MAX_SSH_CONNS)
    {
        SshAuthV.i32 = -1;
        return;
    }
    // The code borrows the reply buffer for this dispatch, and does not put it on the worker stack. It is the largest
    // single frame on the SSH path. The handshake below it is the deepest call chain in the library.
    // temporary_buf_alloc binds the capacity to the allocation.
    mmgr_span reply = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner()),
        .cap = SSH_PKT_BUF_SIZE);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = reply))
    {
        SshAuthV.i32 = -1;
        return; // arena exhausted: fail closed, the caller drops the connection
    }
    size_t n = 0;

    if (msg_type == SSH_MSG_USERAUTH_REQUEST)
    {
        // RFC 4252 sec 5.1: the server ignores a request that arrives after SUCCESS, with no reply. It is not an error.
        PhaseMachineV.auth_complete_args.i = i;
        PhaseMachine.auth_complete(work);
        if (PhaseMachineV.ok)
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = 0;
            return;
        }
        PhaseMachineV.admits_userauth_args.i = i;
        PhaseMachine.admits_userauth(work);
        if (!PhaseMachineV.ok)
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return;
        }
        SshAuthV.slot = i;
        SshAuthV.msg.payload = payload;
        SshAuthV.msg.len = len;
        SshAuthV.out_args.out = reply.buf;
        SshAuthV.out_args.cap = reply.cap;
        protocore_ssh_auth_handle_request(work);
        n = SshAuthV.out_args.out_len;
        if (SshAuthV.i32 != 0)
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span()); // SUCCESS (→ phase OPEN), PK_OK probe, or FAILURE
#if PROTOCORE_ENABLE_SSH_ZLIB
        // zlib@openssh.com: the compression stream starts on the FIRST packet AFTER USERAUTH_SUCCESS
        // (which itself just went out uncompressed). Idempotent - a later re-auth cannot restart it.
        if (n > 0 && reply.buf[0] == SSH_MSG_USERAUTH_SUCCESS)
        {
            Comp.on_auth_success(protocore_ssh_comp_span(), i); // returns 0 after it wrote a reply
        }
#endif
        // sec 4: bound failed attempts per session. Only an actual USERAUTH_FAILURE counts - a
        // SUCCESS or the publickey PK_OK probe does not. Past the threshold, disconnect.
        if (n > 0 && reply.buf[0] == SSH_MSG_USERAUTH_FAILURE && auth_failure_over_threshold(i, reply))
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return; // close the connection
        }
        protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
        SshAuthV.i32 = 0;
        return;
    }

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    if (msg_type == SSH_MSG_USERAUTH_INFO_RESPONSE)
    {
        // RFC 4256 §3.4: the answer of the client to our keyboard-interactive prompt. Only valid during auth, and only
        // with an armed exchange. The handler enforces the second rule. The SUCCESS/FAILURE count is the same as for a
        // USERAUTH_REQUEST. SUCCESS starts s2c compression, and moves the phase forward. A FAILURE counts toward the
        // brute-force limit.
        //
        // RFC 4252 sec 5.1 also covers this one. An answer after SUCCESS is one of the later authentication requests
        // that the server ignores with no reply. It is not a reason to disconnect.
        PhaseMachineV.auth_complete_args.i = i;
        PhaseMachine.auth_complete(work);
        if (PhaseMachineV.ok)
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = 0;
            return;
        }
        PhaseMachineV.admits_userauth_args.i = i;
        PhaseMachine.admits_userauth(work);
        if (!PhaseMachineV.ok)
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return;
        }
        SshAuthV.slot = i;
        SshAuthV.msg.payload = payload;
        SshAuthV.msg.len = len;
        SshAuthV.out_args.out = reply.buf;
        SshAuthV.out_args.cap = reply.cap;
        protocore_ssh_auth_handle_info_response(work);
        n = SshAuthV.out_args.out_len;
        if (SshAuthV.i32 != 0)
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return;
        }
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span());
#if PROTOCORE_ENABLE_SSH_ZLIB
        if (n > 0 && reply.buf[0] == SSH_MSG_USERAUTH_SUCCESS)
        {
            Comp.on_auth_success(protocore_ssh_comp_span(), i);
        }
#endif
        if (n > 0 && reply.buf[0] == SSH_MSG_USERAUTH_FAILURE && auth_failure_over_threshold(i, reply))
        {
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return;
        }
        protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
        SshAuthV.i32 = 0;
        return;
    }
#endif

    // sec 6: 80 and above belong to the service that runs after this one. One of them before the end of authentication
    // is an error. The server MUST then disconnect, preferably with a proper disconnect message, to help the diagnosis.
    if (msg_type >= SSH_MSG_GLOBAL_REQUEST)
    {
        PhaseMachineV.auth_complete_args.i = i;
        PhaseMachine.auth_complete(work);
        if (!PhaseMachineV.ok)
        {
            static const char desc[] = "connection protocol message before authentication";
            size_t dn = 0;
            if (ssh_pkt_build_disconnect(SSH_DISCONNECT_PROTOCOL_ERROR, desc, sizeof(desc) - 1, reply.buf, &dn,
                                         reply.cap) == 0)
            {
                SshNetworkV.ssh_slot = i;
                SshNetworkV.msg.payload = reply.buf;
                SshNetworkV.msg.len = dn;
                SshNetwork.emit(protocore_ssh_network_span());
            }
            protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return;
        }
        protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
        SshConnectionV.chan.slot = i;
        SshConnectionV.msg_type = msg_type;
        SshConnectionV.chan.payload = payload;
        SshConnectionV.chan.len = len;
        SshConnection.dispatch(protocore_ssh_connection_span());
        SshAuthV.i32 = SshConnectionV.i32;
        return;
    }

    // Anything else is a message number this end does not recognize, which RFC 4253 sec 11.4
    // answers and not treats as fatal.
    size_t un = 0;
    if (ssh_pkt_unimplemented(i, reply.buf, &un, reply.cap) == 0)
    {
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = un;
        SshNetwork.emit(protocore_ssh_network_span());
    }
    protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
    SshAuthV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// Password change reply (RFC 4252 sec 8)
// ---------------------------------------------------------------------------

// A change the application finished: send the reply its USERAUTH_REQUEST deferred.
// protocore_ssh_auth_pw_change_take marks the session open on an OK.
void protocore_ssh_auth_passwd_change_reply(const uint8_t *work)
{
    const uint8_t i = SshAuthV.slot;
    // sec 5.1: the server MUST send SSH_MSG_USERAUTH_SUCCESS only one time. After that, it SHOULD ignore all later
    // authentication requests, with no reply. Another method can complete while this change waits. Checked before the
    // take, which moves the phase forward itself on an OK.
    PhaseMachineV.auth_complete_args.i = i;
    PhaseMachine.auth_complete(work);
    if (PhaseMachineV.ok)
    {
        SshAuthV.slot = i;
        protocore_ssh_auth_pw_change_clear(work);
        return;
    }
    SshPwChange pw = protocore_ssh_auth_pw_change_take(i);
    if (pw == PROTOCORE_SSH_PW_CHANGE_NONE)
    {
        return;
    }
    mmgr_span reply = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (uint8_t *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner()),
        .cap = SSH_PKT_BUF_SIZE);
    size_t n = 0;
    int built = -1;
    SshAuthV.out_args.out = reply.buf;
    SshAuthV.out_args.cap = reply.cap;
    if (EMBED_CALL(spat.ok, SpatiumCfg, .span = reply) && pw == PROTOCORE_SSH_PW_CHANGE_OK)
    {
        protocore_ssh_auth_build_success(work);
        built = SshAuthV.i32;
        n = SshAuthV.out_args.out_len;
    }
    else if (EMBED_CALL(spat.ok, SpatiumCfg, .span = reply))
    {
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(work);
        built = SshAuthV.i32;
        n = SshAuthV.out_args.out_len;
    }
    if (built == 0)
    {
        SshNetworkV.ssh_slot = i;
        SshNetworkV.msg.payload = reply.buf;
        SshNetworkV.msg.len = n;
        SshNetwork.emit(protocore_ssh_network_span());
    }
    protocore_plain_guard()->persistent_buf_release(reply.buf, protocore_plain_owner());
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshAuthVars SshAuthV;

#endif // PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
