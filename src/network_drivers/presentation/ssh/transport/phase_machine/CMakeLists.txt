# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(network_drivers/presentation/ssh/transport/phase_machine
  GATE PROTOCORE_ENABLE_SSH OR PROTOCORE_ENABLE_SSH_CLIENT
  SOURCES phase_machine.c
  PRIVATE_DEPS
    network_drivers/presentation/ssh/common
    network_drivers/presentation/ssh/transport/transport
)
