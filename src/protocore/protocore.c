// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore.c
 * @brief Layer 7 (Application) - HTTP routing and request handler implementation.
 *
 * **Dispatch pipeline (called from handle())**
 * ```
 * handle()
 *   └─ Session.tick()                 ← drain the session event queue
 *   └─ for each connection:
 *        PARSE_COMPLETE          → Http.match_and_execute()
 *        PARSE_ERROR             → send_text(400)
 *        PARSE_ENTITY_TOO_LARGE  → send_text(413)
 *        PARSE_URI_TOO_LONG      → send_text(414)
 *        PARSE_NOT_IMPLEMENTED   → send_text(501)
 *        PARSE_BAD_VERSION       → send_text(505)
 * ```
 *
 * **HttpRoute table**
 * Routes are in a fixed-size array of `HttpRoute` structs. The table supports
 * both exact and wildcard (suffix `*`) routes. Exact routes always take
 * priority, because the loop checks them in insertion order, and returns on
 * the first match.
 *
 * **Connection close ownership** All TCP I/O and close steps go through the transport connection API. That is
 * Tcp.conn->send / Tcp.conn->flush / Tcp.conn->begin_close / Tcp.conn->close / Tcp.conn->abort_slot. This layer
 * addresses a connection by its index, and owns no part of its lifecycle. The transport releases the pool entry before
 * it sends the FIN/RST. Thus a stack event that fires during the close finds the entry already free, and does nothing.
 *
 * L7 chooses only the kind of close. `Tcp.conn->close(slot)` is a graceful local close, and
 * `Tcp.conn->abort_slot(slot)` is a hard reset. `Tcp.conn->begin_close(slot)` is the drain-then-close dwell.
 */

#include "protocore.h"
#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "crypto/rng/rng.h"                      // Rng: the CSRF secret's seed
#include "network_drivers/presentation/http/http.h"
#include "network_drivers/presentation/http/route/http_route/http_route.h"
#include "network_drivers/presentation/presentation.h" // http_protocore_set_poll (install the instance-bound HTTP poll)
#include "network_drivers/session/session.h"           // Protocols: the registry, owned by the session layer
#include "network_drivers/tls/tls.h"
#include "network_drivers/transport/tcp/common/common.h"     // TcpConn and conn_pool: the connections of this server.
#include "network_drivers/transport/tcp/protocol/protocol.h" // ConnPool.init starts the pool.
#include "network_drivers/transport/tcp/tcp.h"
#include "numeros_scribo/numeros_scribo.h"   // The diag document is a frame spec, with no concatenation.
#include "proximus_operor/proximus_operor.h" // Each move here goes into our own buffer (proxim.read).
#include "server/clock/clock.h"              // The QUIC poll stamp and the request timeout (protocore_millis()).
#include "server/core/proto_handler/proto_handler.h"
#include "server/core/worker/worker.h" // The diag document is a borrow, and not a stack array.
#include "server/core/worker/worker.h"
#include "shared/hex/hex.h"
#include "shared/mime/mime.h"
#include "verba_scribo/verba_scribo.h" // Sb: the frame builder
#if PROTOCORE_ENABLE_HTTP2
#include "network_drivers/presentation/http/http2/h2_server/h2_server.h"
#endif
#if PROTOCORE_ENABLE_HTTP3
#include "network_drivers/presentation/http/http3/h3_server/h3_server.h"     // the request seam begin() installs
#include "network_drivers/presentation/http/http3/quic_server/quic_server.h" // protocore_quic_server_begin / _poll
#endif
#if PROTOCORE_ENABLE_HTTP_DELIVERY
#include "services/file_transfer/http_delivery/http_delivery.h" // protocore_delivery_cache_control (SWR directive)
#endif
#if PROTOCORE_ENABLE_CSRF
#include "server/security/csrf/csrf.h"
#endif
#if PROTOCORE_ENABLE_WEBDAV
#include "network_drivers/application/webdav/webdav.h"
#include "server/io/webdav_handler/webdav_handler.h" // try_serve_dav()
#endif
#if PROTOCORE_ENABLE_METRICS || PROTOCORE_ENABLE_STATS
#include "network_drivers/application/web_assets/web_assets.h" // PROTOCORE_METRICS_PROM / PROTOCORE_STATS_JSON (generated)
#endif

#if PROTOCORE_ENABLE_HTTP_DELIVERY
static embed_u8 http_delivery_work[16]; // the borrow an entry takes; HttpDelivery never reads it
#endif
static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

// No <string.h> and no <stdio.h>. Every scan, compare, copy and search on this layer goes through
// cellularum_laboro/cellularum_laboro.h, and nothing here formats. The functions strnlen and the strcasecmp pair are
// POSIX, and not ISO C. Thus they are absent under -std=c11 on a libc that conforms.

// The outbound-transfer state is not here. Each kind of transfer belongs to the TU that runs it. The chunked-send state
// belongs to server/response.c. The file-send state belongs to
// network_drivers/application/file_serving/file_serving.c. The poll below asks each owner if it holds a connection,
// and does not read its state.

// The own state of the server, owned here (internal linkage). It has the handler for a request that matched nothing,
// and the destination of the access log. It also has the registered ports, and the HTTP/3 credentials until begin()
// binds them. Nothing outside this file reads it.
//
// The three listener arrays are the registration intent, and not a second copy of listener_pool[]. listen() names a
// port before pool_init() runs. Thus the code cannot bind it at its final place yet. The call begin() turns each entry
// into a listener_pool[] binding, and after that the transport owns it.
typedef struct
{
    RequestLogCb log_cb; ///< Per-request access-log hook; may be null.

    embed_u16 listen_ports[MAX_LISTENERS];  ///< Ports registered via listen() / begin_http().
    ProtoConn listen_protos[MAX_LISTENERS]; ///< Protocol for each registered listener.
    embed_bool listen_tls[MAX_LISTENERS];   ///< True for TLS listeners (listen_tls()).
    embed_u8 listener_count;                ///< Registered listeners.

#if PROTOCORE_ENABLE_HTTP3
    const embed_u8 *h3_cert;
    embed_word h3_cert_len;
    embed_u8 h3_seed[32];
    embed_u16 h3_port;
    embed_bool h3_enabled;
#endif
} ServerCtx;

// Static storage duration zero-initializes every field: no handlers bound, no listeners registered.
static ServerCtx s_inst;

void protocore_server_reset(void)
{
    // The state of the server is in the files that own it, by design. But "start over" is one concern. Thus it is one
    // call, and not a checklist that each caller must keep in agreement. The blank template is in rodata. Thus the
    // reset is a plain copy, and never makes a EMBED_SIZEOF(ServerCtx) temporary on the stack of the caller.
    static const ServerCtx blank = {0};
    s_inst = blank;
    HttpRoutes.reset(protocore_http_route_span());
#if PROTOCORE_ENABLE_WEBSOCKET
    (void)set_ws_origin(EMBED_NULL);
#endif
    Http.reset(
        protocore_http_span()); // the not-found handler; while it is not null, it answers in place of the built-in 404
#if PROTOCORE_ENABLE_AUTH
    // A credential id names a row by index, and a route holds that id. Thus the two tables empty together. Routes that
    // stay point to rows that the table cannot get to, and the table has a bound.
    Auth.reset(protocore_http_auth_span());
#endif
    Mnt.reset(mnt_work); // the same, for the mount id a static or DAV route holds
#if PROTOCORE_ENABLE_WEBDAV
    Dav.reset(protocore_webdav_handler_span());
#endif
#if PROTOCORE_ENABLE_WEBSOCKET
    // And the same for the ws / sse handler sets: a route holds the id that route_add returned. Thus the tables empty
    // with the routes. If they stay, each new registration appends a set that no route can get to. Both tables have a
    // bound. They fill, route_add starts to refuse, and an upgrade then records no handlers.
    Ws.route_reset(protocore_ws_span());
#endif
#if PROTOCORE_ENABLE_SSE
    Sse.route_reset(protocore_sse_span());
#endif
    // The tasks that the pipeline runs on. While they run, handle() gives the work to them, and does nothing itself.
    // Thus a reset that does not stop them leaves the server in service.
    SessionV.workers->stop(protocore_worker_span());
    protocore_resp_reset();
    protocore_middleware_reset();
    Signal.reset(protocore_signaling_span());
}

void on_request_log(RequestLogCb cb)
{
    s_inst.log_cb = cb;
}

// Record a completed response: bump stats counters and fire the access-log hook.
// The request's method/path are still intact in http_pool[slot_id] (http_reset
// has not run yet at the call sites).
void note_response(embed_u8 slot_id, int code, int body_len)
{
    // Deposited, and not counted here. The loop knows the status at the instant that it goes out, and a reader finds it
    // in the `signaling` module. A count here is a second count, beside the one that every reader already uses.
    SignalV.put.code = code;
    Signal.put_response(protocore_signaling_span());
    if (s_inst.log_cb)
    {
        const HttpReq *r = &http_pool[slot_id];
        s_inst.log_cb(r->method, r->path, code, body_len);
    }
}

embed_i32 listen(embed_u16 port, ProtoConn proto)
{
    if (s_inst.listener_count >= MAX_LISTENERS)
    {
        return (embed_i32)PROTOCORE_ERR_LISTENER_FULL;
    }
    s_inst.listen_ports[s_inst.listener_count] = port;
    s_inst.listen_protos[s_inst.listener_count] = proto;
    s_inst.listen_tls[s_inst.listener_count] = EMBED_FALSE;
    s_inst.listener_count++;
    // Return the listener id (its index), and not PROTOCORE_OK. The call begin() binds listener_pool[i] from
    // s_inst.listen_ports[i], and the accept path stamps that same index onto the connection. Thus
    // protocore_relay_publish() / protocore_ssh_forward_begin() must match against this id. Errors are negative.
    return (embed_i32)(s_inst.listener_count - 1);
}

#if PROTOCORE_HAS_SCHEDULER
// The per-tick entry of the worker task (registered with protocore_workers_start below), on ESP32 only. Thus the build
// compiles it only where it has a caller. On the host, the pipeline runs inline through handle().
static void protocore_pump_trampoline(int worker_id)
{
    service_once(worker_id);
}
#endif

#if PROTOCORE_ENABLE_HTTP3

#endif // PROTOCORE_ENABLE_HTTP3

// Installed by begin() as the on_poll of the HTTP ProtoHandler. Thus the worker loop pumps HTTP through the same seam
// as every other protocol. The ProtoHandler seam takes a plain connection index, and http_poll_slot() needs only that.
// The route table and the connection pools are single global owners. Thus there is no per-server context to pass
// through.
static void protocore_http_on_poll(embed_u8 slot)
{
    HttpV.slot = slot;
    Http.poll_slot(protocore_http_span());
}

embed_i32 proto_begin(const WebServerConfig *cfg)
{
    if (s_inst.listener_count == 0
#if PROTOCORE_ENABLE_HTTP3
        && !s_inst.h3_enabled // an HTTP/3-only server binds UDP, not a TCP listener
#endif
    )
    {
        return (embed_i32)PROTOCORE_ERR_NO_LISTENERS;
    }
    // The idle deadline of the connection is its lifetime, and this layer owns it. The pool gets the number, and not
    // the config to read it from.
    SessionV.conn_timeout_ms = (cfg != EMBED_NULL) ? cfg->conn_timeout_ms : CONN_TIMEOUT_MS;
    ConnPoolV.life.conn_timeout_ms = SessionV.conn_timeout_ms;
    ConnPool.init(protocore_conn_pool_span());
#if PROTOCORE_ENABLE_AUTH
    // A new server key secret on each begin(). The secret is in the own borrow of the auth module, and the hash that
    // derives it runs in the region beside it. Thus one span serves both.
    Auth.rekey(protocore_http_auth_span());
#endif
#if PROTOCORE_ENABLE_CSRF
    {
        // Seed the CSRF HMAC secret from the generator, which binds and seeds itself on first use
        // and redraws from the platform on its own schedule.
        embed_u8 sec[32];
        RngV.fill_args.out = sec;
        RngV.fill_args.len = EMBED_SIZEOF(sec);
        Rng.fill(protocore_rng_span());
        CsrfV.secret_args.secret = sec;
        CsrfV.secret_args.len = EMBED_SIZEOF(sec);
        Csrf.set_secret(protocore_csrf_span());
    }
#endif
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        HttpConnV.slot = i;
        HttpConn.reset(protocore_http_conn_span());
    }
#if PROTOCORE_ENABLE_WEBSOCKET
    Ws.init(protocore_ws_span());
#endif
#if PROTOCORE_ENABLE_SSE
    Sse.init(protocore_sse_span());
#endif
    for (embed_u8 i = 0; i < s_inst.listener_count; i++)
    {
        TcpListenerV.idx = i;
        TcpListenerV.bind.port = s_inst.listen_ports[i];
        TcpListenerV.bind.proto = s_inst.listen_protos[i];
        TcpListenerV.bind.tls = s_inst.listen_tls[i];
        // An SSH session is quiet while its user reads, and RFC 4254 sets no idle limit. Thus an SSH port takes
        // PROTOCORE_SSH_IDLE_MS, and each other port takes the idle limit of the pool.
        TcpListenerV.bind.idle_ms = (s_inst.listen_protos[i] == PROTO_SSH) ? PROTOCORE_SSH_IDLE_MS : 0u;
        TcpListener.add(protocore_tcp_listener_span());
        if (TcpListenerV.i32 < 0)
        {
            // The server opens each port or none. Thus the next start finds each port free.
            TcpListener.stop_all(protocore_tcp_listener_span());
            return (embed_i32)PROTOCORE_ERR_LISTEN_FAILED;
        }
    }
#if PROTOCORE_ENABLE_HTTP3
    // Bind the HTTP/3 QUIC server's UDP port. Requests dispatch through the route table via the
    // trampoline; protocore_quic_server_poll() runs in service_once.
    if (s_inst.h3_enabled)
    {
        QuicServerConfig h3cfg = {0};
        h3cfg.cert_der = s_inst.h3_cert;
        h3cfg.cert_len = s_inst.h3_cert_len;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = h3cfg.ed25519_seed, .at = s_inst.h3_seed,
                   .size = EMBED_SIZEOF(h3cfg.ed25519_seed));
        h3cfg.rng = protocore_h3_server_rng;
        // No app pointer: the trampoline dispatches through the global route table. The QUIC server
        // records whether it came up and protocore_quic_server_poll() reads its own answer.
        QuicServer.begin_args.port = s_inst.h3_port;
        QuicServer.begin_args.cfg = &h3cfg;
        QuicServer.begin_args.on_field = protocore_h3_server_field;
        QuicServer.begin_args.on_request = protocore_h3_server_request;
        QuicServer.begin_args.ready = protocore_h3_server_ready;
        QuicServer.begin_args.app = EMBED_NULL;
        QuicServer.begin(protocore_quic_server_span());
    }
#endif
#if PROTOCORE_HAS_SCHEDULER
    // Routes and listeners do not change after this point. Start the worker task(s) that drive the pipeline off the
    // loop() of the user. On the host, the pipeline runs inline through handle().
    WorkersV.pump = protocore_pump_trampoline;
    SessionV.workers->start(protocore_worker_span());
#endif
    return (embed_i32)PROTOCORE_OK;
}

// The start behind one more listener. A start that fails takes that listener off the list. Thus a sketch can try again
// and again, and each try finds an entry for its listener.
static embed_i32 begin_behind_listener(const WebServerConfig *cfg)
{
    const embed_i32 rc = proto_begin(cfg);
    if (rc != (embed_i32)PROTOCORE_OK)
    {
        s_inst.listener_count--;
    }
    return rc;
}

embed_i32 begin_http(embed_u16 port, const WebServerConfig *cfg)
{
    embed_i32 rc = listen(port, PROTO_HTTP);
    if (rc < 0)
    {
        return rc;
    }
    return begin_behind_listener(cfg);
}

#if PROTOCORE_ENABLE_HTTP3
embed_bool protocore_h3_cert(const embed_u8 *cert_der, embed_word cert_len, const embed_u8 ed25519_seed[32],
                             embed_u16 port)
{
    if (!cert_der || cert_len == 0 || !ed25519_seed)
    {
        return EMBED_FALSE;
    }
    s_inst.h3_cert = cert_der;
    s_inst.h3_cert_len = cert_len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = s_inst.h3_seed, .at = ed25519_seed,
               .size = EMBED_SIZEOF(s_inst.h3_seed));
    s_inst.h3_port = port;
    s_inst.h3_enabled = EMBED_TRUE;
    return EMBED_TRUE;
}

#endif // PROTOCORE_ENABLE_HTTP3

#if PROTOCORE_ENABLE_TLS
embed_bool tls_cert(const embed_u8 *cert, embed_word cert_len, const embed_u8 *key, embed_word key_len)
{
    return protocore_tls_global_init(cert, cert_len, key, key_len);
}

embed_i32 listen_tls(embed_u16 port)
{
    if (s_inst.listener_count >= MAX_LISTENERS)
    {
        return (embed_i32)PROTOCORE_ERR_LISTENER_FULL;
    }
    s_inst.listen_ports[s_inst.listener_count] = port;
    s_inst.listen_protos[s_inst.listener_count] = PROTO_HTTP;
    s_inst.listen_tls[s_inst.listener_count] = EMBED_TRUE;
    s_inst.listener_count++;
    return (embed_i32)PROTOCORE_OK;
}

embed_i32 begin_tls(embed_u16 port, const embed_u8 *cert, embed_word cert_len, const embed_u8 *key, embed_word key_len,
                    const WebServerConfig *cfg)
{
    if (!tls_cert(cert, cert_len, key, key_len))
    {
        return (embed_i32)PROTOCORE_ERR_LISTEN_FAILED;
    }
    embed_i32 rc = listen_tls(port);
    if (rc < 0)
    {
        return rc;
    }
    return begin_behind_listener(cfg);
}

#endif // PROTOCORE_ENABLE_TLS

embed_i32 restart(const WebServerConfig *cfg)
{
    if (s_inst.listener_count == 0)
    {
        return (embed_i32)PROTOCORE_ERR_NO_LISTENERS;
    }
    stop();
    return proto_begin(cfg);
}

void stop(void)
{
#if PROTOCORE_HAS_SCHEDULER
    // Stop the worker task(s) before the close of the connections that they service.
    SessionV.workers->stop(protocore_worker_span());
#endif
    TcpListener.stop_all(protocore_tcp_listener_span());
    ConnPool.stop(protocore_conn_pool_span());
    Session.stop(protocore_session_span());
    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        HttpConnV.slot = i;
        HttpConn.reset(protocore_http_conn_span());
    }
#if PROTOCORE_ENABLE_WEBSOCKET
    Ws.init(protocore_ws_span());
#endif
#if PROTOCORE_ENABLE_SSE
    Sse.init(protocore_sse_span());
#endif
}

/**
 * @brief Fill the fields every route kind shares, whatever its type.
 *
 * The code stores the path null-terminated, and truncates it to MAX_PATH_LEN. Its shape decides two match modes at
 * once. Thus the dispatcher never reads the string again. A `*` at the end is a prefix match, and a `/:` at each
 * position marks a path-parameter route. Regex and the interface filter get their inactive defaults, for the caller to
 * override.
 *
 * @param r    HttpRoute to initialize.
 * @param path URL path to match, e.g. a trailing-star prefix or a `:name` segment.
 */
void fill_route_base(HttpRoute *r, const char *path)
{
    // The copy terminates the destination itself and hands back what it wrote. Thus the length the
    // two shape tests need comes out of the move and not from a second walk over those bytes.
    embed_word len = EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = r->path, .src = path, .cap = MAX_PATH_LEN);
    r->is_active = EMBED_TRUE;
    r->is_wildcard = (len > 0 && r->path[len - 1] == '*');
    // If, and not where. The sieve sweeps the whole field for a fixed cost. It does not stop at the first `/`, because
    // a route path has many of them.
    r->is_param = EMBED_CALL(cellul.has, CatenaFinitaCfg, .src = r->path, .cap = MAX_PATH_LEN,
                             .other = "/:", .other_cap = EMBED_SIZEOF("/:"), .ci = EMBED_FALSE);
    r->is_regex = EMBED_FALSE;
    r->iface_filter = PROTOCORE_IF_ANY;
#if PROTOCORE_ENABLE_AUTH
    // Stated, and not taken from the zeroed entry, because zero is a valid credential id. Thus a route with no
    // credentials must state that. If not, the first set that a caller registers guards every route in the table.
    r->auth_id = PROTOCORE_AUTH_NONE;
#endif
#if PROTOCORE_ENABLE_WEBSOCKET
    r->ws_id = PROTOCORE_WS_NONE; // same reason: zero names a real handler set
#endif
#if PROTOCORE_ENABLE_SSE
    r->sse_id = PROTOCORE_SSE_NONE; // same reason
#endif
#if PROTOCORE_ENABLE_FILE_SERVING
    r->mnt_id = PROTOCORE_MNT_NONE; // same reason
#endif
}

void on_http(const char *path, HttpMethod method, Handler callback)
{
    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == EMBED_NULL)
    {
        return;
    }

    fill_route_base(r, path);
    r->type = ROUTE_HTTP;
    r->method = method;
    r->callback = callback;
}

void on_http_iface(const char *path, HttpMethod method, Handler callback, protocore_if_kind iface)
{
    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == EMBED_NULL)
    {
        return;
    }

    fill_route_base(r, path);
    r->type = ROUTE_HTTP;
    r->method = method;
    r->callback = callback;
    r->iface_filter = iface;
}

void set_ap_ip(embed_u32 ap_ip)
{
    protocore_ap_ip = ap_ip;
}

void on_regex(const char *pattern, HttpMethod method, Handler callback)
{
    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == EMBED_NULL)
    {
        return;
    }

    fill_route_base(r, pattern);
    r->type = ROUTE_HTTP;
    r->method = method;
    r->callback = callback;
    r->is_regex = EMBED_TRUE;
}

#if PROTOCORE_ENABLE_AUTH
void on_http_auth(const char *path, HttpMethod method, Handler callback, const char *realm, const char *user,
                  const char *pass, embed_bool digest)
{
    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == EMBED_NULL)
    {
        return;
    }

    fill_route_base(r, path);
    r->type = ROUTE_HTTP;
    r->method = method;
    r->callback = callback;
    // The credential goes to the module that checks it; the route keeps only the id naming it.
    AuthV.cred.realm = realm;
    AuthV.cred.user = user;
    AuthV.cred.pass = pass;
    AuthV.cred.digest = digest;
    Auth.add(protocore_http_auth_span());
    r->auth_id = AuthV.u8;
}
#endif // PROTOCORE_ENABLE_AUTH

#if PROTOCORE_ENABLE_WEBSOCKET
void on_ws(const char *path, WsConnectHandler on_connect, WsMessageHandler on_message, WsCloseHandler on_close)
{
    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == EMBED_NULL)
    {
        return;
    }

    fill_route_base(r, path);
    r->type = ROUTE_WS;
    WsV.route.on_connect = on_connect;
    WsV.route.on_message = on_message;
    WsV.route.on_close = on_close;
    Ws.route_add(protocore_ws_span());
    r->ws_id = WsV.u8;
}
#endif // PROTOCORE_ENABLE_WEBSOCKET

#if PROTOCORE_ENABLE_SSE
void on_sse(const char *path, SseConnectHandler on_connect)
{
    HttpRoute *http_routes_ptr = HttpRoutes.add(protocore_http_route_span());
    HttpRoute *r = http_routes_ptr;
    if (r == EMBED_NULL)
    {
        return;
    }

    fill_route_base(r, path);
    r->type = ROUTE_SSE;
    SseV.route.on_connect = on_connect;
    Sse.route_add(protocore_sse_span());
    r->sse_id = SseV.u8;
}
#endif // PROTOCORE_ENABLE_SSE

void on_not_found(Handler callback)
{
    HttpV.cb = callback;
    Http.set_not_found(protocore_http_span());
}

// set_cors() / set_cache_control() live in server/response.c, with the buffers they fill.

#if PROTOCORE_ENABLE_HTTP_DELIVERY
embed_bool set_cache_control_swr(embed_u32 max_age_s, embed_u32 swr_s)
{
    // Build the directive with the RFC 5861 core so the header and the protocore_delivery_swr decision
    // can never drift apart.
    char directive[64];
    HttpDeliveryV.cache_control_args.max_age_s = max_age_s;
    HttpDeliveryV.cache_control_args.swr_s = swr_s;
    HttpDeliveryV.cache_control_args.out = directive;
    HttpDeliveryV.cache_control_args.cap = EMBED_SIZEOF(directive);
    HttpDelivery.cache_control(http_delivery_work);
    if (HttpDeliveryV.n == 0)
    {
        return EMBED_FALSE;
    }
    set_cache_control(directive);
    return EMBED_TRUE;
}
#endif

#if PROTOCORE_ENABLE_WEBSOCKET
void ws_dispatch_message(const WsConn *ws)
{
    WsV.id = ws->route_id;
    Ws.route_message(protocore_ws_span());
    if (WsV.message_handler != EMBED_NULL)
    {
        WsV.message_handler(ws->ws_id);
    }
}

void ws_dispatch_close(const WsConn *ws)
{
    WsV.id = ws->route_id;
    Ws.route_close(protocore_ws_span());
    if (WsV.close_handler != EMBED_NULL)
    {
        WsV.close_handler(ws->ws_id);
    }
}
#endif // PROTOCORE_ENABLE_WEBSOCKET

/**
 * @brief Main application tick - tick the session layer then dispatch completed requests.
 *
 * Call this repeatedly from loop(). Each call runs one service_once() pass. That is a Session.tick() (timeout sweeps +
 * event-queue drain), then a poll of every connection that this worker owns. The poll dispatches a completed request,
 * and answers a parse failure.
 *
 * On ESP32 the worker task drives that pass on its own core. Thus this returns immediately and
 * loop() is free.
 */
void handle(void)
{
#if PROTOCORE_HAS_SCHEDULER
    SessionV.workers->running(protocore_worker_span());
    if (WorkersV.ok)
    {
        return;
    }
#endif
    service_once(0); // the inline path is worker 0: the pools are all its own
}

void service_once(int worker_id)
{
    // The iteration's stamp. One read of the source per pass, before anything reads the time. Thus
    // every step of the pass measures against the same instant. A caller that needs the live value
    // - a latency measurement, an elapsed time - calls Clock.millis() again and reads the delta.
    Clock.millis(Clock.internal);

    // Install the poll of HTTP. Thus the dispatch loop below pumps it through the ProtoHandler.on_poll seam (see
    // http_poll_slot). This occurs here, and not only in begin(). Thus a caller that drives service_once() directly
    // still gets it. One pointer store, a negligible cost at the poll rate.
    HttpConnV.poll = protocore_http_on_poll;
    HttpConn.set_poll(protocore_http_conn_span());

    SessionV.worker_id = worker_id;
    Session.tick(protocore_session_span());

#if PROTOCORE_ENABLE_HTTP3
    // Drive the QUIC/HTTP-3 server: ingest queued datagrams, run the engines (which dispatch requests
    // through the route table), flush replies. One worker owns it. Thus requests stay single-threaded.
    if (worker_id == 0)
    {
        QuicServer.now_ms = Clock.ms;
        H3Server.poll(EMBED_NULL);
        QuicServer.poll(protocore_quic_server_span());
    }
#endif

    for (embed_u8 i = 0; i < MAX_CONNS; i++)
    {
        // This worker services only the connections that it owns (all of them at N=1).
        if (conn_pool[i].owner != worker_id)
        {
            continue;
        }

        // Ack-on-consume: open the TCP receive window again. The amount is the bytes that each consumer
        // (HTTP/WS/TLS/service) drained from the ring of this connection on the previous pass. The transport owns the
        // window math. We only push it one time per connection per loop.
        ConnPoolV.slot = i;
        ConnPool.ack_consumed(protocore_conn_pool_span());

        // Every protocol, also HTTP, goes through the single ProtoHandler.on_poll seam. Thus there is no per-protocol
        // branch here. HTTP gets to it through http_protocore_set_poll() -> http_poll_slot(). The singleton pollers
        // (SSH etc.) gate on CONN_ACTIVE inside their own on_poll.
        ProtocolsV.proto = conn_pool[i].proto;
        Protocols.get(protocore_session_span());
        const ProtoHandler *ph = ProtocolsV.handler;
        if (ph && ph->on_poll)
        {
            ph->on_poll(i);
        }
    }

    // Run any callbacks app code deferred to this worker (race-free push path).
    WorkersV.worker_id = worker_id;
    SessionV.workers->run_deferred(protocore_worker_span());
}

embed_bool defer(embed_u8 slot, protocore_deferred_fn fn, void *arg)
{
    if (slot >= MAX_CONNS)
    {
        return EMBED_FALSE;
    }
    // HttpRoute to the worker that owns the connection. Thus the callback runs single-threaded, beside the own work of
    // that connection.
    WorkersV.worker_id = conn_pool[slot].owner;
    WorkersV.defer_args.fn = fn;
    WorkersV.defer_args.arg = arg;
    SessionV.workers->defer(protocore_worker_span());
    return WorkersV.ok;
}

// ---------------------------------------------------------------------------
// Diagnostic endpoint
// ---------------------------------------------------------------------------

#if PROTOCORE_ENABLE_DIAG

// The build-info document. Every value is a compile-time constant. Thus the code finds nothing at runtime. Each flag
// selects one of two literals, and each size constant renders as a decimal. A frame spec, as every other one here. Thus
// the conversions come from the shared engine.

EMBED_BEGIN_DECLS

// A flag indexes this, and !!flag is 0 or 1. Thus the selection is a load, with no branch.
static const char *const PROTOCORE_DIAG_BOOL[2] = {"false", "true"};

static const mmgr_field DIAG_DOC[] = {
    {MMGR_FK_LIT, 0, 31, "{\"lib\":\"ProtoCore\",\"features\":{"},
    {MMGR_FK_LIT, 0, 12, "\"websocket\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 7, ",\"sse\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 13, ",\"multipart\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 16, ",\"file_serving\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 8, ",\"auth\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 10, ",\"webdav\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 8, ",\"coap\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 8, ",\"snmp\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 9, ",\"opcua\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 9, ",\"umati\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 10, ",\"modbus\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 8, ",\"mqtt\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 13, ",\"mtconnect\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 9, ",\"redis\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 7, ",\"ftp\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 8, ",\"smtp\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 7, ",\"smb\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 10, ",\"syslog\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 24, ",\"protocore_ntp_server\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 14, ",\"dns_server\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 8, ",\"nats\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 9, ",\"stomp\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 10, ",\"statsd\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 7, ",\"jwt\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 7, ",\"tls\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 9, ",\"http2\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 9, ",\"http3\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 7, ",\"ssh\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 14, ",\"ws_deflate\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 9, ",\"range\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 8, ",\"csrf\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 19, ",\"accept_throttle\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 19, ",\"per_ip_throttle\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 16, ",\"auth_lockout\":"},
    MMGR_STR,
    {MMGR_FK_LIT, 0, 12, "},\"config\":{"},
    {MMGR_FK_LIT, 0, 12, "\"MAX_CONNS\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 15, ",\"RX_BUF_SIZE\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 17, ",\"BODY_BUF_SIZE\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 14, ",\"MAX_ROUTES\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 15, ",\"MAX_HEADERS\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 16, ",\"MAX_PATH_LEN\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 15, ",\"MAX_KEY_LEN\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 15, ",\"MAX_VAL_LEN\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 17, ",\"MAX_QUERY_LEN\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 20, ",\"MAX_QUERY_PARAMS\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 19, ",\"CONN_TIMEOUT_MS\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 21, ",\"RESP_HDR_BUF_SIZE\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 19, ",\"WS_HDR_BUF_SIZE\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 21, ",\"CORS_HDR_BUF_SIZE\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 19, ",\"EVT_QUEUE_DEPTH\":"},
    MMGR_U32,
    {MMGR_FK_LIT, 0, 2, "}}"},
    MMGR_END,
};

// Worst case: every flag rendering as the longer "false", every size at a embed_u32's ten digits.
#define PROTOCORE_DIAG_DOC_LEN 975u
EMBED_STATIC_ASSERT(PROTOCORE_DIAG_DOC_LEN + PROTOCORE_CELL_COST <= PROTOCORE_PLAIN_WORK_DIAG,
                    "PROTOCORE_PLAIN_WORK_DIAG must cover the document of diag()");

void diag(embed_u8 slot_id)
{
    // Every exit releases the cell, because the document is transient.
    char *doc = (char *)protocore_plain_guard()->temporary_buf_alloc(PROTOCORE_DIAG_DOC_LEN, protocore_plain_owner());
    if (doc == EMBED_NULL ||
        EMBED_CALL(numer.build, NumerosCfg, .out = doc, .cap = PROTOCORE_DIAG_DOC_LEN, .spec = DIAG_DOC,
                   .vals = (const mmgr_fval[]){MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_WEBSOCKET]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_SSE]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_MULTIPART]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_FILE_SERVING]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_AUTH]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_WEBDAV]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_COAP]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_SNMP]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_OPCUA]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_UMATI]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_MODBUS]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_MQTT]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_MTCONNECT]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_REDIS]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_FTP]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_SMTP]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_SMB]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_SYSLOG]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_NTP_SERVER]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_DNS_SERVER]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_NATS]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_STOMP]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_STATSD]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_JWT]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_TLS]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_HTTP2]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_HTTP3]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_SSH]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_WS_DEFLATE]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_RANGE]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_CSRF]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_ACCEPT_THROTTLE]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_PER_IP_THROTTLE]),
                                               MMGR_VSTR(PROTOCORE_DIAG_BOOL[!!PROTOCORE_ENABLE_AUTH_LOCKOUT]),
                                               MMGR_VU32((embed_u32)MAX_CONNS),
                                               MMGR_VU32((embed_u32)RX_BUF_SIZE),
                                               MMGR_VU32((embed_u32)BODY_BUF_SIZE),
                                               MMGR_VU32((embed_u32)MAX_ROUTES),
                                               MMGR_VU32((embed_u32)MAX_HEADERS),
                                               MMGR_VU32((embed_u32)MAX_PATH_LEN),
                                               MMGR_VU32((embed_u32)MAX_KEY_LEN),
                                               MMGR_VU32((embed_u32)MAX_VAL_LEN),
                                               MMGR_VU32((embed_u32)MAX_QUERY_LEN),
                                               MMGR_VU32((embed_u32)MAX_QUERY_PARAMS),
                                               MMGR_VU32((embed_u32)CONN_TIMEOUT_MS),
                                               MMGR_VU32((embed_u32)RESP_HDR_BUF_SIZE),
                                               MMGR_VU32((embed_u32)WS_HDR_BUF_SIZE),
                                               MMGR_VU32((embed_u32)CORS_HDR_BUF_SIZE),
                                               MMGR_VU32((embed_u32)EVT_QUEUE_DEPTH)},
                   .nvals = 49) == 0)
    {
        protocore_plain_guard()->buf_release(doc, protocore_plain_owner());
        send_text(slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN, ""); // fail closed: no partial document reaches the wire
        return;
    }
    send_text(slot_id, 200, PROTOCORE_MIME_JSON, doc); // reads doc. Thus it runs before the release
    protocore_plain_guard()->buf_release(doc, protocore_plain_owner());
}
EMBED_END_DECLS

#endif
