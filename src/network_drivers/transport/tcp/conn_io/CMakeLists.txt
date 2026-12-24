# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/transport/tcp/conn_io
  HEADER_ONLY
  DEPS
    network_drivers/transport/tcp/common
    network_drivers/transport/tcp/protocol
)
