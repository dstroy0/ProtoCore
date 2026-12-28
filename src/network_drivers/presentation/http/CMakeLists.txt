# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/http
  SOURCES http.c
  DEPS
    network_drivers/presentation/http/http_parser
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/presentation/http/auth
    network_drivers/presentation/http/route/http_route
    network_drivers/session
    network_drivers/transport/tcp/common
    network_drivers/transport/tcp/protocol
    network_drivers/tls
    server/clock
    server/io/webdav_handler
    server/security/auth_lockout
    server/security/csrf
    server/security/forwarded_trust
)

add_subdirectory(auth)
add_subdirectory(http2)
add_subdirectory(http3)
add_subdirectory(http_fields)
add_subdirectory(http_tokens)
add_subdirectory(http_head)
add_subdirectory(http_parser)
add_subdirectory(httpcache)
add_subdirectory(route)
add_subdirectory(sse)
add_subdirectory(websocket)


