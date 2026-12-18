# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The physical layer, answered by a loopback. Its own module and not part of the host arm above:
# 13 envs take it and 204 take the arm. Thus a suite that needs a wire is saying something narrower
# than "run on the host".

protocore_add_module(test/core_setup/hal/host/physical
  SOURCES
    physical_mock.c
  DEPS
    network_drivers/physical/physical
)
