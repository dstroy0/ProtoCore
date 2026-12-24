# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/application/file_serving
  GATE PROTOCORE_ENABLE_FILE_SERVING
  SOURCES file_serving.c
  DEPS
    network_drivers/presentation/http/http_parser
    network_drivers/presentation/http/route/http_route
    server/storage/mnt
  PRIVATE_DEPS
    server/core/worker
    mmgr
    network_drivers/application/http_range
    network_drivers/presentation/http
    network_drivers/session
    network_drivers/transport/tcp
    network_drivers/transport/tcp/protocol
    server/storage/filesystem
    shared/hex
    shared/http_date
    shared/mime
    shared/time_compat
)
