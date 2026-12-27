// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file auth.h
 * @brief RFC 4252 user authentication.
 *
 * After NEWKEYS, the client requests the "ssh-userauth" service. The server accepts it, and then drives
 * SSH_MSG_USERAUTH_REQUEST exchanges until a method succeeds or the connection drops. The answer to the "none" method
 * is always a failure that advertises the methods that can continue (RFC 4252 sec 5.2). Thus a client finds the
 * supported methods.
 */

#ifndef PROTOCORE_AUTH_AUTH_H
#define PROTOCORE_AUTH_AUTH_H

#include "network_drivers/presentation/ssh/common/common.h"
#include "spatium/spatium.h"

EMBED_BEGIN_DECLS

/** @brief Parsed SSH_MSG_USERAUTH_REQUEST. */
typedef struct
{
    char user[SSH_AUTH_USER_MAX];         ///< User name, null-terminated.
    char service[32];                     ///< Requested service ("ssh-connection").
    char method[24];                      ///< Method name ("none", "password", "publickey", "keyboard-interactive").
    char password[SSH_AUTH_PASS_MAX];     ///< Password (method == "password"); the old one on a change.
    char new_password[SSH_AUTH_PASS_MAX]; ///< New password when is_pw_change (RFC 4252 sec 8).
    embed_bool is_password;               ///< True if the parser found a password method-request.
    embed_bool is_pw_change;              ///< True if the request set the change-password flag.
    embed_bool is_kbdint;                 ///< True if the parser found a keyboard-interactive method-request.

    // publickey method (RFC 4252 §7)
    embed_bool is_pubkey;            ///< True if the parser found a publickey method-request.
    embed_bool has_signature;        ///< True if the request carried a signature.
    char pk_algo[SSH_AUTH_ALGO_MAX]; ///< Public-key algorithm name.
    const embed_u8 *pk_blob;         ///< Public-key blob (points into the payload).
    embed_u32 pk_blob_len;           ///< Length of pk_blob.
    const embed_u8 *signature;       ///< Raw signature bytes (points into the payload).
    embed_u32 signature_len;         ///< Length of signature.
    const embed_u8 *signed_prefix;   ///< Bytes of the request that the signature covers.
    embed_word signed_prefix_len;    ///< Length of signed_prefix (payload up to the signature).
} SshAuthReq;

/**
 * @brief Application callback that validates a username/password pair.
 * @return true to accept the credentials.
 */
typedef embed_bool (*SshPasswordCb)(const char *user, const char *password);

/**
 * @brief Application callback that STARTS a password change (RFC 4252 sec 8) for connection @p connection_index.
 *
 * The application owns the store and its encryption, and a store can be slow (flash). This callback must not block. It
 * copies what it needs, starts its own work, and returns. When the change finishes, or fails to verify @p old_password,
 * the application reports the outcome with protocore_ssh_auth_pw_change_report(). The reply to the client waits until
 * then.
 *
 * Thus the SSH worker never waits on the store. The code wipes @p old_password / @p new_password after this returns.
 */
typedef void (*SshPasswordChangeCb)(embed_u8 connection_index, const char *user, const char *old_password,
                                    const char *new_password);

/** @brief The password-change state of a connection: idle, with the application, or finished in either way. */
typedef enum
{
    PROTOCORE_SSH_PW_CHANGE_NONE,
    PROTOCORE_SSH_PW_CHANGE_BUSY,
    PROTOCORE_SSH_PW_CHANGE_OK,
    PROTOCORE_SSH_PW_CHANGE_FAIL,
} SshPwChange;

/**
 * @brief Take the finished change outcome of connection @p i, and clear it back to NONE.
 *
 * @return OK or FAIL once the application reported, NONE while idle or still in flight.
 */

/**
 * @brief True after connection @p i went too long with no authentication (RFC 4252 sec 4).
 *
 * RFC 4252 sec 4: the server SHOULD have a timeout for authentication, and disconnect when the period ends with no
 * accepted authentication. The RECOMMENDED timeout period is 10 minutes. The clock starts on the first call for a
 * connection, and stops when authentication completes. SSH_AUTH_TIMEOUT_MS of 0 disables it. Poll it, and disconnect
 * when it answers true.
 */

SshPwChange protocore_ssh_auth_pw_change_take(embed_u8 i);

/**
 * @brief Application callback that decides if @p user has authorization for a public key. @p blob is the "ssh-rsa"
 *        public-key blob.
 * @return true if the key may authenticate this user.
 */
typedef embed_bool (*SshPubkeyCb)(const char *user, const embed_u8 *blob, embed_word blob_len);

#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE

#endif

/** @brief RFC 4252 sec 5: the body of one userauth message. */
typedef struct
{
    const embed_u8 *payload; ///< the message body
    embed_word len;          ///< how many bytes it has
} SshAuthMsgArgs;

/** @brief The destination of a reply, as a buffer or as a span. */
typedef struct
{
    embed_u8 *out;      ///< the destination of a reply
    embed_word out_len; ///< the bytes that the call wrote
    embed_word cap;     ///< how much room it has
    mmgr_span *w;       ///< the span of a publickey request build
} SshAuthOutArgs;

/** @brief RFC 4252 sec 5 / sec 7: the names one USERAUTH_REQUEST carries, and the key it offers. */
typedef struct
{
    const embed_u8 *sid;     ///< the session identifier it signs over, or EMBED_NULL for the request form
    embed_word sid_len;      ///< its length; ignored when sid is EMBED_NULL
    const char *user;        ///< the user name
    const char *service;     ///< the service name, normally "ssh-connection"
    const char *pk_algo;     ///< the public key algorithm name
    const embed_u8 *pk_blob; ///< the public key blob
    embed_word pk_len;       ///< its length
} SshUserauthArgs;

/** @brief RFC 4252 sec 7 / sec 8: the checks for an attempt of each method. */
typedef struct
{
    SshPasswordCb password_cb;              ///< the check for a password attempt
    SshPasswordChangeCb password_change_cb; ///< the receiver of a change request
    SshPubkeyCb pubkey_cb;                  ///< the check for a public key
} SshAuthCbs;

/**
 * @brief The SSH authentication protocol (RFC 4252): what a connection must satisfy before a service runs.
 *
 * A caller sets the members a call takes, invokes it through ::SshAuth, and reads the outcome off
 * the same handle.
 *
 * @var SshAuthVars::slot
 *                               the SSH connection that a call acts on
 * @var SshAuthVars::msg_type
 *                               the message a dispatch routes (sec 6: 50-79 here, 80+ need auth)
 * @var SshAuthVars::msg
 *                               sec 5 the message body of a dispatch
 * @var SshAuthVars::out_args
 *                               the destination of a reply
 * @var SshAuthVars::req
 *                               where a parse lands the request (sec 5)
 * @var SshAuthVars::partial
 *                               the failure is a partial success (sec 5.1)
 * @var SshAuthVars::userauth
 *                               sec 5 / sec 7 the fields one request names
 * @var SshAuthVars::cbs
 *                               the checks for an attempt of each method
 * @var SshAuthVars::ok
 *                               a call's true/false outcome
 * @var SshAuthVars::i32
 *                               a call's signed outcome
 * @var SshAuthNs::set_password_cb
 *                                         install the password check
 * @var SshAuthNs::set_password_change_cb
 *                                         install the change handler
 * @var SshAuthNs::set_pubkey_cb
 *                                         install the public key check
 * @var SshAuthNs::pw_change_report
 *                                         report a finished change back to the connection
 * @var SshAuthNs::pw_change_clear
 *                                         drop a pending change on the connection
 * @var SshAuthNs::passwd_change_reply
 *                                         send the reply a finished change deferred
 * @var SshAuthNs::write_publickey_request
 *                                         build a publickey request into out_args.w (sec 7)
 * @var SshAuthNs::timed_out
 *                                         the connection went too long with no authentication (sec 4)
 * @var SshAuthNs::reset
 *                                         clear the authentication state of the connection
 * @var SshAuthNs::user_of
 *                                         the user name of the connection into userauth.user, or EMBED_NULL (sec 5)
 * @var SshAuthNs::parse_request
 *                                         parse a USERAUTH_REQUEST into req (sec 5)
 * @var SshAuthNs::build_failure
 *                                         write USERAUTH_FAILURE (sec 5.1)
 * @var SshAuthNs::build_success
 *                                         write USERAUTH_SUCCESS (sec 5.1)
 * @var SshAuthNs::handle_request
 *                                         answer a USERAUTH_REQUEST
 * @var SshAuthNs::handle_info_response
 *                                         answer a USERAUTH_INFO_RESPONSE (RFC 4256 sec 3.4)
 * @var SshAuthNs::dispatch
 *                                         route messages 50 to 79
 */
typedef struct
{
    embed_u8 slot;            ///< the SSH connection that a call acts on
    embed_u8 msg_type;        ///< the message a dispatch routes
    SshAuthReq *req;          ///< where a parse lands the request (sec 5)
    embed_bool partial;       ///< the failure is a partial success (sec 5.1)
    SshAuthMsgArgs msg;       ///< sec 5 the message body of a dispatch
    SshAuthOutArgs out_args;  ///< the destination of a reply
    SshUserauthArgs userauth; ///< sec 5 / sec 7 the fields one request names
    SshAuthCbs cbs;           ///< the check for an attempt
    embed_bool ok;
    int i32;
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
#endif
} SshAuthVars;

/** @brief The operands and the outcome. */
extern SshAuthVars SshAuthV;

/** @brief The entries. */
typedef struct
{
    void (*const set_password_cb)(const embed_u8 *work);
    void (*const set_password_change_cb)(const embed_u8 *work);
    void (*const set_pubkey_cb)(const embed_u8 *work);
    void (*const pw_change_report)(const embed_u8 *work);
    void (*const pw_change_clear)(const embed_u8 *work);
    void (*const passwd_change_reply)(const embed_u8 *work);
    void (*const write_publickey_request)(const embed_u8 *work);
    void (*const timed_out)(const embed_u8 *work);
    void (*const reset)(const embed_u8 *work);
    void (*const user_of)(const embed_u8 *work);
    void (*const parse_request)(const embed_u8 *work);
    void (*const build_failure)(const embed_u8 *work);
    void (*const build_success)(const embed_u8 *work);
    void (*const handle_request)(const embed_u8 *work);
    void (*const handle_info_response)(const embed_u8 *work);
    void (*const dispatch)(embed_u8 *work);
} SshAuthNs;

// What the table binds, defined one time in the .c, with one parameter each. All other data of an entry is an operand
// in SshAuthV, or a region of the borrow at a fixed offset.
/** @brief Install the password-verification callback (nullptr → all fail). */
void protocore_ssh_auth_set_password_cb(const embed_u8 *work);
/** @brief Install the password-change start callback (nullptr → the server refuses change requests as busy). */
void protocore_ssh_auth_set_password_change_cb(const embed_u8 *work);
/** @brief Install the publickey-authorization callback (nullptr → all fail). */
void protocore_ssh_auth_set_pubkey_cb(const embed_u8 *work);
/**
 * @brief Report the outcome of the change that the start callback began for the connection of the call.
 *
 * @p ok true when the old password verified, and the store kept the new one. Moves the connection to OK or FAIL, and
 * the next poll drains that into the deferred reply. A no-op when no change is in flight (a stale report after the
 * connection left).
 */
void protocore_ssh_auth_pw_change_report(const embed_u8 *work);
/**
 * @brief Drop a parked password change, with no reply to it.
 *
 * RFC 4252 sec 5.1 sends SSH_MSG_USERAUTH_SUCCESS one time. Thus the code discards a change whose answer arrives after
 * another method succeeded, and does not answer it.
 */
void protocore_ssh_auth_pw_change_clear(const embed_u8 *work);
/** @brief Send the deferred reply of a finished password change (RFC 4252 sec 8) on connection @p i. */
void protocore_ssh_auth_passwd_change_reply(const embed_u8 *work);
/**
 * @brief Write the "publickey" USERAUTH_REQUEST body that RFC 4252 sec 7 signs and sends.
 *
 * sec 7 gives one field order, and uses it two times. The signature covers:
 *
 * ```
 *     string    session identifier
 *     byte      SSH_MSG_USERAUTH_REQUEST
 *     string    user name
 *     string    service name
 *     string    "publickey"
 *     boolean   TRUE
 *     string    public key algorithm name
 *     string    public key to be used for authentication
 * ```
 *
 * and the request that carries the signature is the same bytes from SSH_MSG_USERAUTH_REQUEST on,
 * with the signature appended. Writing it in one place is what keeps the two identical - a
 * verifier hashes what arrived. Thus any divergence here is a signature that never validates.
 */
void protocore_ssh_auth_write_publickey_request(const embed_u8 *work);
void protocore_ssh_auth_timed_out(const embed_u8 *work);
/**
 * @brief Drop the half-finished authentication state of connection @p i, and wipe its username.
 *
 * The USERAUTH_REQUEST arms a keyboard-interactive exchange, and the matching INFO_RESPONSE uses it. A connection that
 * leaves between the two ends here.
 */
void protocore_ssh_auth_reset(const embed_u8 *work);
/**
 * @brief Give the user name of the connection with the number in @c slot (RFC 4252 sec 5).
 * @post SshAuthV.userauth.user: the name of the last request. After the login, it is the user that authenticated.
 * EMBED_NULL where the connection named no user.
 */
void protocore_ssh_auth_user_of(const embed_u8 *work);
/**
 * @brief Parse an SSH_MSG_USERAUTH_REQUEST into @p req.
 * @post SshAuthV.i32: 0 on success, -1 if malformed.
 */
void protocore_ssh_auth_parse_request(const embed_u8 *work);
/** @brief Build SSH_MSG_USERAUTH_FAILURE, which advertises "password". */
void protocore_ssh_auth_build_failure(const embed_u8 *work);
/** @brief Build SSH_MSG_USERAUTH_SUCCESS. */
void protocore_ssh_auth_build_success(const embed_u8 *work);
/**
 * @brief Handle a USERAUTH_REQUEST end-to-end for connection @p i.
 *
 * Parses the request, checks "password" credentials through the installed callback, and writes USERAUTH_SUCCESS or
 * USERAUTH_FAILURE to @p out. On success, the session gets the authenticated mark, and moves to the connection phase.
 *
 * @post SshAuthV.i32: 0 if the call made a response (check the message type), -1 on parse
 *         error.
 */
void protocore_ssh_auth_handle_request(const embed_u8 *work);
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
/**
 * @brief Handle an SSH_MSG_USERAUTH_INFO_RESPONSE (RFC 4256 §3.4) for connection @p i.
 *
 * The installed password callback verifies the response to the single "Password:" prompt of this server. Here,
 * keyboard-interactive is the challenge-response face of password auth. Writes USERAUTH_SUCCESS or USERAUTH_FAILURE to
 * @p out. Only valid while a keyboard-interactive exchange is pending for the connection (an earlier USERAUTH_REQUEST
 * selected it). If not, it fails.
 *
 * @post SshAuthV.i32: 0 if the call made a response (check the message type), -1 on parse error / no exchange pending.
 */
void protocore_ssh_auth_handle_info_response(const embed_u8 *work);
#endif
/** @brief Dispatch messages 50 to 79; 80 and above need authentication (RFC 4252 sec 6). */
void protocore_ssh_auth_dispatch(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `SshAuth.set_password_cb(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const SshAuthNs SshAuth __attribute__((unused)) = {
    .set_password_cb = protocore_ssh_auth_set_password_cb,
    .set_password_change_cb = protocore_ssh_auth_set_password_change_cb,
    .set_pubkey_cb = protocore_ssh_auth_set_pubkey_cb,
    .pw_change_report = protocore_ssh_auth_pw_change_report,
    .pw_change_clear = protocore_ssh_auth_pw_change_clear,
    .passwd_change_reply = protocore_ssh_auth_passwd_change_reply,
    .write_publickey_request = protocore_ssh_auth_write_publickey_request,
    .timed_out = protocore_ssh_auth_timed_out,
    .reset = protocore_ssh_auth_reset,
    .user_of = protocore_ssh_auth_user_of,
    .parse_request = protocore_ssh_auth_parse_request,
    .build_failure = protocore_ssh_auth_build_failure,
    .build_success = protocore_ssh_auth_build_success,
    .handle_request = protocore_ssh_auth_handle_request,
#if PROTOCORE_ENABLE_SSH_KEYBOARD_INTERACTIVE
    .handle_info_response = protocore_ssh_auth_handle_info_response,
#else
    .handle_info_response = EMBED_NULL,
#endif
    .dispatch = protocore_ssh_auth_dispatch,
};

/**
 * @brief The PROTOCORE_SSH_AUTH_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_ssh_auth_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_AUTH_AUTH_H
