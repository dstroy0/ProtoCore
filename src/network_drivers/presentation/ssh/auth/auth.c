// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file auth.c
 * @brief RFC 4252 user authentication: service request, publickey, password, keyboard-interactive.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h"
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT

#include "cellularum_laboro/cellularum_laboro.h" // The bounded string compare of the wire fields (cellul.eq()).
#include "endian/endian.h"                       // The single source of wire integers (endian.wr32be()).
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/connection/connection.h"         // ssh_connection_dispatch().
#include "network_drivers/presentation/ssh/network/network.h"               // SshNetwork.emit().
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"     // Rsa, PROTOCORE_RSA_KEY_BYTES.
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // ssh_sess[], SshPhase.
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // protocore_ssh_read_string_at() - the RFC 4251 sec 5 string reader.
#include "server/clock/clock.h"               // protocore_millis(): the password-change cooldown clock.
#include "server/core/worker/worker.h"        // temporary_buf_alloc() for the verify buffers.
#include "src/crypto/asymmetric/ecdsa_p256.h" // The size of an ecdsa-sha2-nistp256 key.

#if PROTOCORE_ENABLE_SSH_ZLIB
#include "network_drivers/presentation/ssh/transport/comp/comp.h" // ssh_comp_on_auth_success().
#endif

// Defined below; the RFC 4252 sec 7 handler above it frames a PK_OK through this.
static int build_pk_ok(const SshAuthReq *req, embed_u8 *out, embed_word *out_len, embed_word cap);

// Defined below; the sec 5.1 reply paths above them build through these.
void protocore_ssh_auth_build_failure(const embed_u8 *work);
void protocore_ssh_auth_build_success(const embed_u8 *work);

// ---------------------------------------------------------------------------
// Application password callback
// ---------------------------------------------------------------------------

// All SSH auth state, owned by one instance (internal linkage). One named owner, unreachable from
// any other translation unit.
struct SshAuthStorage
{
    // When the last change started, server-wide: a reconnect does not clear it. Thus the cooldown
    // bounds changes per box and not per connection.
    embed_u32 pw_change_last_ms;
    embed_bool pw_change_ran; ///< false until the first change after a boot: the time above then means nothing
    SshPwChange pw_change[MAX_SSH_CONNS]; ///< Per-connection flight state. A poll drains OK/FAIL.
    // True from the start callback to the report of the application. The report has the number of the connection only.
    // Thus a report for a change that ended with its request must not answer a later change of the same number.
    embed_bool pw_change_open[MAX_SSH_CONNS];
    // sec 4: the implementation SHOULD limit the count of failed authentication attempts that a client can make. Per
    // connection, counted only on a real USERAUTH_FAILURE.
    embed_u8 failures[MAX_SSH_CONNS];
    // sec 4: the server SHOULD have a timeout for authentication. It disconnects if the period ends with no accepted
    // authentication. Stamped on the first poll of the connection, the pass after its accept.
    embed_u32 started_ms[MAX_SSH_CONNS];
    embed_bool started[MAX_SSH_CONNS];
    // sec 5: the user name of the collected state of a connection. The code checks it on every request, and flushes the
    // state when it changes. The parse accepts one service name only. Thus the service never changes.
    struct
    {
        char user[SSH_AUTH_USER_MAX];
        embed_bool known; ///< false until the first USERAUTH_REQUEST of the connection names a user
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
EMBED_STATIC_ASSERT(SSH_AUTH_OFF_CTX + EMBED_SIZEOF(struct SshAuthStorage) <= PROTOCORE_SSH_AUTH_BORROW,
                    "PROTOCORE_SSH_AUTH_BORROW is short of the module context - raise it in protocore_config.h, which"
                    " sums it into its arena");

// The region, at its offset in the caller's borrow.
#define SSH_AUTH_CTX(w)                                                                                                \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const struct SshAuthStorage *)(const void *)((w) + SSH_AUTH_OFF_CTX),                       \
        default: (struct SshAuthStorage *)(void *)((w) + SSH_AUTH_OFF_CTX))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_SSH_AUTH_BORROW persistent bytes
} SshAuthOwnCtx;
static SshAuthOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(ssh_auth_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_SSH_AUTH_BORROW));
LocusCarcerum(ssh_auth_span_site, MMGR_MAXIMUM_SECURITY(ssh_auth_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_ssh_auth_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&ssh_auth_span_site.ssh_auth_span_cells,
                                                                 PROTOCORE_SSH_AUTH_BORROW);
    }
    return s_own.borrow;
}

// Count one failure for connection @p i. At the threshold, write the sec 4 DISCONNECT into @p out, and report that the
// caller must close. RFC 4250 sec 4.2.2 assigns the reason SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE to an
// authentication with no more attempts.
static embed_bool auth_failure_over_threshold(embed_u8 i, mmgr_span out)
{
    SSH_AUTH_CTX(protocore_ssh_auth_span())->failures[i]++;
    if (SSH_AUTH_CTX(protocore_ssh_auth_span())->failures[i] < SSH_MAX_AUTH_ATTEMPTS)
    {
        return EMBED_FALSE;
    }
    static const char desc[] = "too many authentication failures";
    embed_word n = 0;
    // A packet buffer holds the message. A build that fails leaves the length 0, and no packet goes out for that.
    (void)ssh_pkt_build_disconnect(SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE, desc, EMBED_SIZEOF(desc) - 1, out.buf,
                                   &n, out.cap);
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.payload = out.buf;
    SshNetworkV.msg.len = n;
    SshNetwork.emit(protocore_ssh_network_span());
    return EMBED_TRUE;
}

// All that one connection collected across authentication attempts: the armed keyboard-interactive exchange, and the
// deferred password change. Wiped, and not cleared, because both hold a user name.
static void auth_flush_state(embed_u8 i)
{
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] = PROTOCORE_SSH_PW_CHANGE_NONE;
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].pending = EMBED_FALSE;
    mmgr_buf_zero(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user,
                  EMBED_SIZEOF(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user));
#endif
}

// RFC 4252 sec 5: a client can send a new request at any time. The server MUST then abandon the attempt before it, and
// continue with the new one. Thus each request flushes the state of the connection, for the same user and for another.
static void auth_attempt_begin(embed_u8 i, const char *user)
{
    auth_flush_state(i);
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user, .src = user,
               .cap = EMBED_SIZEOF(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user));
    SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].known = EMBED_TRUE;
}

void protocore_ssh_auth_write_publickey_request(const embed_u8 *work)
{
    (void)work;
    mmgr_span *w = SshAuthV.out_args.w;
    const embed_u8 *sid = SshAuthV.userauth.sid;
    const embed_word sid_len = SshAuthV.userauth.sid_len;
    const char *user = SshAuthV.userauth.user;
    const char *service = SshAuthV.userauth.service;
    const char *pk_algo = SshAuthV.userauth.pk_algo;
    const embed_u8 *pk_blob = SshAuthV.userauth.pk_blob;
    const embed_word pk_len = SshAuthV.userauth.pk_len;
    if (sid != EMBED_NULL)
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

void protocore_ssh_auth_timed_out(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshAuthV.slot;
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
    const embed_u32 now = Clock.ms;
    if (!SSH_AUTH_CTX(protocore_ssh_auth_span())->started[i])
    {
        SSH_AUTH_CTX(protocore_ssh_auth_span())->started_ms[i] = now;
        SSH_AUTH_CTX(protocore_ssh_auth_span())->started[i] = EMBED_TRUE;
        SshAuthV.ok = EMBED_FALSE;
        return;
    }
    // Unsigned subtraction. Thus a wrap of the millisecond counter yields the true elapsed time.
    SshAuthV.ok = (now - SSH_AUTH_CTX(protocore_ssh_auth_span())->started_ms[i]) >= (embed_u32)SSH_AUTH_TIMEOUT_MS;
    return;
}

void protocore_ssh_auth_reset(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshAuthV.slot;
    if (i >= MAX_SSH_CONNS)
    {
        return;
    }
    auth_flush_state(i); // the cooldown stamp survives: it is server-wide
    SSH_AUTH_CTX(protocore_ssh_auth_span())->failures[i] = 0;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->started[i] = EMBED_FALSE;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].known = EMBED_FALSE;
    mmgr_buf_zero(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user,
                  EMBED_SIZEOF(SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user));
}

void protocore_ssh_auth_user_of(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshAuthV.slot;
    const embed_bool known = (embed_bool)(i < MAX_SSH_CONNS && SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].known);
    SshAuthV.userauth.user = known ? SSH_AUTH_CTX(protocore_ssh_auth_span())->ident[i].user : EMBED_NULL;
}

void protocore_ssh_auth_set_password_cb(const embed_u8 *work)
{
    (void)work;
    SshPasswordCb cb = SshAuthV.cbs.password_cb;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb = cb;
}

void protocore_ssh_auth_set_password_change_cb(const embed_u8 *work)
{
    (void)work;
    SshPasswordChangeCb cb = SshAuthV.cbs.password_change_cb;
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_cb = cb;
}

void protocore_ssh_auth_set_pubkey_cb(const embed_u8 *work)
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
static int protocore_ssh_auth_handle_pubkey(embed_u8 i, const SshAuthReq *req, embed_u8 *out, embed_word *out_len,
                                            embed_word cap)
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
    embed_word sid_len = 0;
    const embed_u8 *sid = ssh_session_id(i, &sid_len);
    // The cell below holds SSH_PKT_BUF_SIZE octets of the request. No key that this end verifies needs more. A longer
    // request gets a USERAUTH_FAILURE.
    if (sid == EMBED_NULL || req->signed_prefix_len > SSH_PKT_BUF_SIZE)
    {
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(protocore_ssh_auth_span());
        *out_len = SshAuthV.out_args.out_len;
        return SshAuthV.i32;
    }
    mmgr_span signed_data = EMBED_CALL(spat.from, SpatiumCfg,
                                       .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(
                                           PROTOCORE_SSH_SIGNED_DATA_MAX, protocore_plain_owner()),
                                       .cap = PROTOCORE_SSH_SIGNED_DATA_MAX);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = signed_data))
    {
        SshAuthV.out_args.out = out;
        SshAuthV.out_args.cap = cap;
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(protocore_ssh_auth_span());
        *out_len = SshAuthV.out_args.out_len;
        return SshAuthV.i32; // arena exhausted: fail closed
    }
    // The cell holds the largest session id and the request, by the test above.
    embed_word sd = 0;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = signed_data.buf + sd, .val = (embed_u32)sid_len,
               .width = MMGR_ENDIAN_32);
    sd += 4;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = signed_data.buf + sd, .src = sid, .bytes = sid_len);
    sd += sid_len;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = signed_data.buf + sd, .src = req->signed_prefix,
               .bytes = req->signed_prefix_len);
    sd += req->signed_prefix_len;

    embed_bool sig_ok = ssh_pubkey_verify(i, req->pk_algo, req->pk_blob, req->pk_blob_len, req->signature,
                                          req->signature_len, signed_data.buf, sd);
    protocore_plain_guard()->buf_release(signed_data.buf, protocore_plain_owner());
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

void protocore_ssh_auth_parse_request(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *payload = SshAuthV.msg.payload;
    const embed_word len = SshAuthV.msg.len;
    SshAuthReq *req = SshAuthV.req;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = req, .val = 0, .bytes = EMBED_SIZEOF(*req));
    if (len < 1 || payload[0] != SSH_MSG_USERAUTH_REQUEST)
    {
        SshAuthV.i32 = -1;
        return;
    }

    embed_word off = 1;
    if (!read_string(payload, len, &off, req->user, EMBED_SIZEOF(req->user)))
    {
        SshAuthV.i32 = -1;
        return;
    }
    if (!read_string(payload, len, &off, req->service, EMBED_SIZEOF(req->service)))
    {
        SshAuthV.i32 = -1;
        return;
    }
    // RFC 4252 sec 5: the service to start after auth must be one the server offers, and it sits
    // inside the signed blob. Thus a service the server never checks is one the signature does not bind.
    if (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->service, .other = "ssh-connection",
                    .cap = EMBED_SIZEOF(req->service), .ci = EMBED_FALSE))
    {
        SshAuthV.i32 = -1;
        return;
    }
    if (!read_string(payload, len, &off, req->method, EMBED_SIZEOF(req->method)))
    {
        SshAuthV.i32 = -1;
        return;
    }

    if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "password",
                   .cap = EMBED_SIZEOF(req->method), .ci = EMBED_FALSE))
    {
        // boolean (FALSE = not a password change) || string password [|| string new-password]
        if (off >= len)
        {
            SshAuthV.i32 = -1;
            return;
        }
        req->is_pw_change = payload[off] != 0; // RFC 4252 sec 8: TRUE means old || new
        off++;
        // A change request carries the new password too; the handler routes it to the change callback.
        if (!read_string(payload, len, &off, req->password, EMBED_SIZEOF(req->password)) ||
            (req->is_pw_change && !read_string(payload, len, &off, req->new_password, EMBED_SIZEOF(req->new_password))))
        {
            // The caller drops a refused request. Thus the wipe of the two passwords is here.
            mmgr_buf_zero(req->password, EMBED_SIZEOF(req->password));
            mmgr_buf_zero(req->new_password, EMBED_SIZEOF(req->new_password));
            SshAuthV.i32 = -1;
            return;
        }
        req->is_password = EMBED_TRUE;
    }
    else if (EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = req->method, .other = "publickey",
                        .cap = EMBED_SIZEOF(req->method), .ci = EMBED_FALSE))
    {
        // boolean has_signature || string algo || string pubkey-blob [|| string signature]
        if (off >= len)
        {
            SshAuthV.i32 = -1;
            return;
        }
        req->has_signature = payload[off++] != 0;
        if (!read_string(payload, len, &off, req->pk_algo, EMBED_SIZEOF(req->pk_algo)))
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
            const embed_u8 *sigblob;
            embed_u32 sigblob_len;
            if (!protocore_ssh_read_string_at(payload, len, &off, &sigblob, &sigblob_len))
            {
                SshAuthV.i32 = -1;
                return;
            }
            // signature blob = string(sig-algo) || string(raw-signature)
            embed_word so = 0;
            const embed_u8 *salgo;
            embed_u32 salgo_len;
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
                        .cap = EMBED_SIZEOF(req->method), .ci = EMBED_FALSE))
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

void protocore_ssh_auth_build_failure(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = SshAuthV.out_args.out;
    embed_word *out_len = &SshAuthV.out_args.out_len;
    const embed_word cap = SshAuthV.out_args.cap;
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
    embed_u32 ml = (embed_u32)(EMBED_SIZEOF(methods) - 1);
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

void protocore_ssh_auth_build_success(const embed_u8 *work)
{
    (void)work;
    embed_u8 *out = SshAuthV.out_args.out;
    embed_word *out_len = &SshAuthV.out_args.out_len;
    const embed_word cap = SshAuthV.out_args.cap;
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
static int build_pk_ok(const SshAuthReq *req, embed_u8 *out, embed_word *out_len, embed_word cap)
{
    embed_u32 al =
        (embed_u32)EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = req->pk_algo, .cap = EMBED_SIZEOF(req->pk_algo));
    if (cap < (embed_word)1 + 4 + al + 4 + req->pk_blob_len)
    {
        return -1;
    }
    embed_word o = 0;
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
static int build_info_request(embed_u8 *out, embed_word *out_len, embed_word cap)
{
    static const char prompt[] = "Password: ";
    const embed_u32 pl = (embed_u32)(EMBED_SIZEOF(prompt) - 1);
    const embed_word need = 1 + 4 + 4 + 4 + 4 + 4 + pl + 1; // msg,name,instr,lang,num-prompts,prompt,echo
    if (cap < need)
    {
        return -1;
    }
    embed_word o = 0;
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

void protocore_ssh_auth_handle_request(const embed_u8 *work)
{
    const embed_u8 i = SshAuthV.slot;
    const embed_u8 *payload = SshAuthV.msg.payload;
    const embed_word len = SshAuthV.msg.len;
    embed_u8 *out = SshAuthV.out_args.out;
    embed_word *out_len = &SshAuthV.out_args.out_len;
    const embed_word cap = SshAuthV.out_args.cap;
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
    // server MUST check them in every message. If they change, it MUST flush all collected authentication states. The
    // parse checked the service name.
    auth_attempt_begin(i, req.user);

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
        embed_word ul = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = req.user,
                                   .cap = EMBED_SIZEOF(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user) - 1);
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
        embed_u32 now = Clock.ms;
        embed_u32 elapsed = now - SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_last_ms;
        if (!SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_open[i] &&
            (!SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_ran ||
             elapsed >= PROTOCORE_SSH_PW_CHANGE_COOLDOWN_MS) &&
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_cb != EMBED_NULL)
        {
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_last_ms = now;
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_ran = EMBED_TRUE;
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_open[i] = EMBED_TRUE;
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] = PROTOCORE_SSH_PW_CHANGE_BUSY;
            SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_cb(i, req.user, req.password, req.new_password);
            mmgr_buf_zero(req.password, EMBED_SIZEOF(req.password));
            mmgr_buf_zero(req.new_password, EMBED_SIZEOF(req.new_password));
            *out_len = 0; // the reply follows once the application reports
            SshAuthV.i32 = 0;
            return;
        }
        mmgr_buf_zero(req.password, EMBED_SIZEOF(req.password));
        mmgr_buf_zero(req.new_password, EMBED_SIZEOF(req.new_password));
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
        ok = SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb != EMBED_NULL &&
             SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb(req.user, req.password);
    }
#else
    embed_bool ok = EMBED_FALSE;
#endif

    // Wipe both passwords from the stack regardless of the outcome.
    mmgr_buf_zero(req.password, EMBED_SIZEOF(req.password));
    mmgr_buf_zero(req.new_password, EMBED_SIZEOF(req.new_password));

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

void protocore_ssh_auth_pw_change_report(const embed_u8 *work)
{
    (void)work;
    const embed_u8 slot = SshAuthV.slot;
    const embed_bool ok = SshAuthV.ok;
    if (slot >= MAX_SSH_CONNS)
    {
        return;
    }
    SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change_open[slot] = EMBED_FALSE;
    // The request of this change ended, by a new request or by the close of the connection. The outcome answers
    // nothing.
    if (SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[slot] != PROTOCORE_SSH_PW_CHANGE_BUSY)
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

void protocore_ssh_auth_pw_change_clear(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshAuthV.slot;
    if (i < MAX_SSH_CONNS)
    {
        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] = PROTOCORE_SSH_PW_CHANGE_NONE;
    }
}

// True when the application reported the outcome of the change of connection @p i, and no reply took it yet.
static embed_bool pw_change_done(embed_u8 i)
{
    return (embed_bool)(i < MAX_SSH_CONNS &&
                        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] != PROTOCORE_SSH_PW_CHANGE_NONE &&
                        SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_change[i] != PROTOCORE_SSH_PW_CHANGE_BUSY);
}

SshPwChange protocore_ssh_auth_pw_change_take(embed_u8 i)
{
    if (!pw_change_done(i))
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
void protocore_ssh_auth_handle_info_response(const embed_u8 *work)
{
    const embed_u8 i = SshAuthV.slot;
    const embed_u8 *payload = SshAuthV.msg.payload;
    const embed_word len = SshAuthV.msg.len;
    embed_u8 *out = SshAuthV.out_args.out;
    embed_word *out_len = &SshAuthV.out_args.out_len;
    const embed_word cap = SshAuthV.out_args.cap;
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
    embed_word off = 1;
    if (off + 4 > len)
    {
        SshAuthV.i32 = -1;
        return;
    }
    embed_u32 nr = ((embed_u32)payload[off] << 24) | ((embed_u32)payload[off + 1] << 16) |
                   ((embed_u32)payload[off + 2] << 8) | (embed_u32)payload[off + 3];
    off += 4;

    char resp[SSH_AUTH_PASS_MAX];
    embed_bool ok = EMBED_FALSE;
    if (nr == 1 && read_string(payload, len, &off, resp, EMBED_SIZEOF(resp)))
    {
        ok = SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb &&
             SSH_AUTH_CTX(protocore_ssh_auth_span())->pw_cb(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user, resp);
    }

    // Wipe the response and the remembered user from memory regardless of outcome.
    mmgr_buf_zero(resp, EMBED_SIZEOF(resp));
    mmgr_buf_zero(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user,
                  EMBED_SIZEOF(SSH_AUTH_CTX(protocore_ssh_auth_span())->ki[i].user));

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

// Answers the message that SshAuthV names into @p reply: a USERAUTH_REQUEST, or the answer of the client to a
// keyboard-interactive prompt (RFC 4256 sec 3.4). Returns 0, or -1 when the caller must close the connection.
static embed_i32 userauth_answer(const embed_u8 *work, embed_u8 i, mmgr_span reply)
{
    // RFC 4252 sec 5.1: the server ignores a request that arrives after SUCCESS, with no reply. It is not an error. An
    // answer to a prompt after SUCCESS is such a request too.
    PhaseMachineV.auth_complete_args.i = i;
    PhaseMachine.auth_complete(work);
    if (PhaseMachineV.ok)
    {
        return 0;
    }
    PhaseMachineV.admits_userauth_args.i = i;
    PhaseMachine.admits_userauth(work);
    if (!PhaseMachineV.ok)
    {
        return -1;
    }
    SshAuthV.slot = i;
    SshAuthV.out_args.out = reply.buf;
    SshAuthV.out_args.cap = reply.cap;
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    if (SshAuthV.msg_type == SSH_MSG_USERAUTH_INFO_RESPONSE)
    {
        protocore_ssh_auth_handle_info_response(work); // it takes the answer only while a prompt is open
    }
    else
#endif
    {
        protocore_ssh_auth_handle_request(work);
    }
    const embed_word n = SshAuthV.out_args.out_len;
    if (SshAuthV.i32 != 0)
    {
        return -1;
    }
    if (n == 0u)
    {
        return 0; // a password change started, and its reply goes out when the application reports the outcome
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.payload = reply.buf;
    SshNetworkV.msg.len = n;
    SshNetwork.emit(protocore_ssh_network_span()); // SUCCESS (→ phase OPEN), PK_OK probe, or FAILURE
#if PROTOCORE_ENABLE_SSH_ZLIB
    // zlib@openssh.com: the compression stream starts on the first packet after USERAUTH_SUCCESS, which itself has no
    // compression. A second call changes nothing.
    if (reply.buf[0] == SSH_MSG_USERAUTH_SUCCESS)
    {
        Comp.on_auth_success(protocore_ssh_comp_span(), i); // returns 0 after it wrote a reply
    }
#endif
    // RFC 4252 sec 4: a session has a limit of failed attempts. Only a USERAUTH_FAILURE counts. A SUCCESS and the PK_OK
    // of a public key do not. Past the limit, the connection closes.
    return reply.buf[0] == SSH_MSG_USERAUTH_FAILURE && auth_failure_over_threshold(i, reply) ? -1 : 0;
}

void protocore_ssh_auth_dispatch(embed_u8 *work) // NOSONAR(c:S995): the SshAuthNs table fixes it
{
    const embed_u8 i = SshAuthV.slot;
    const embed_u8 msg_type = SshAuthV.msg_type;
    const embed_u8 *payload = SshAuthV.msg.payload;
    const embed_word len = SshAuthV.msg.len;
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
        .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner()),
        .cap = SSH_PKT_BUF_SIZE);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = reply))
    {
        SshAuthV.i32 = -1;
        return; // arena exhausted: fail closed, the caller drops the connection
    }

    embed_bool of_userauth = (embed_bool)(msg_type == SSH_MSG_USERAUTH_REQUEST);
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    of_userauth = (embed_bool)(of_userauth || msg_type == SSH_MSG_USERAUTH_INFO_RESPONSE);
#endif
    if (of_userauth)
    {
        const embed_i32 outcome = userauth_answer(work, i, reply);
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
        SshAuthV.i32 = outcome;
        return;
    }

    // sec 6: 80 and above belong to the service that runs after this one. One of them before the end of authentication
    // is an error. The server MUST then disconnect, preferably with a proper disconnect message, to help the diagnosis.
    if (msg_type >= SSH_MSG_GLOBAL_REQUEST)
    {
        PhaseMachineV.auth_complete_args.i = i;
        PhaseMachine.auth_complete(work);
        if (!PhaseMachineV.ok)
        {
            static const char desc[] = "connection protocol message before authentication";
            embed_word dn = 0;
            // A build that fails leaves the length 0, and no packet goes out for that.
            (void)ssh_pkt_build_disconnect(SSH_DISCONNECT_PROTOCOL_ERROR, desc, EMBED_SIZEOF(desc) - 1, reply.buf, &dn,
                                           reply.cap);
            SshNetworkV.ssh_slot = i;
            SshNetworkV.msg.payload = reply.buf;
            SshNetworkV.msg.len = dn;
            SshNetwork.emit(protocore_ssh_network_span());
            protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
            SshAuthV.i32 = -1;
            return;
        }
        protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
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
    embed_word un = 0;
    (void)ssh_pkt_unimplemented(i, reply.buf, &un, reply.cap); // a build that fails leaves the length 0
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.payload = reply.buf;
    SshNetworkV.msg.len = un;
    SshNetwork.emit(protocore_ssh_network_span());
    protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
    SshAuthV.i32 = 0;
    return;
}

// ---------------------------------------------------------------------------
// Password change reply (RFC 4252 sec 8)
// ---------------------------------------------------------------------------

// A change the application finished: send the reply its USERAUTH_REQUEST deferred.
// protocore_ssh_auth_pw_change_take marks the session open on an OK.
void protocore_ssh_auth_passwd_change_reply(const embed_u8 *work)
{
    const embed_u8 i = SshAuthV.slot;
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
    if (!pw_change_done(i))
    {
        return;
    }
    // The take opens the session on an OK. Thus the memory of the answer comes first. With none, the outcome waits for
    // the next poll.
    mmgr_span reply = EMBED_CALL(
        spat.from, SpatiumCfg,
        .buf = (embed_u8 *)protocore_plain_guard()->temporary_buf_alloc(SSH_PKT_BUF_SIZE, protocore_plain_owner()),
        .cap = SSH_PKT_BUF_SIZE);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = reply))
    {
        return;
    }
    SshAuthV.out_args.out = reply.buf;
    SshAuthV.out_args.cap = reply.cap;
    if (protocore_ssh_auth_pw_change_take(i) == PROTOCORE_SSH_PW_CHANGE_OK)
    {
        protocore_ssh_auth_build_success(work);
    }
    else
    {
        SshAuthV.partial = EMBED_FALSE;
        protocore_ssh_auth_build_failure(work);
    }
    SshNetworkV.ssh_slot = i;
    SshNetworkV.msg.payload = reply.buf;
    SshNetworkV.msg.len = SshAuthV.out_args.out_len; // a packet buffer holds each of the two answers
    SshNetwork.emit(protocore_ssh_network_span());
    protocore_plain_guard()->buf_release(reply.buf, protocore_plain_owner());
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshAuthVars SshAuthV;

#endif // PROTOCORE_ENABLE_SSH || PROTOCORE_ENABLE_SSH_CLIENT
