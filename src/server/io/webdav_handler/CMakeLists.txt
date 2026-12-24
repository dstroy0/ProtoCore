# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(server/io/webdav_handler
  GATE PROTOCORE_ENABLE_WEBDAV
  SOURCES webdav_handler.c
  PRIVATE_DEPS
    server/core/worker
    crypto/rng
    mmgr
    network_drivers/application/webdav
    network_drivers/presentation/http
    network_drivers/presentation/http/http_parser
    network_drivers/presentation/http/route/http_route
    network_drivers/transport/tcp
    server/clock
    shared/hex
    shared/mime
)
