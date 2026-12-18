# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

protocore_add_module(services/iot/lwm2m/lwm2m_tlv
  GATE PROTOCORE_ENABLE_LWM2M
  SOURCES lwm2m_tlv.c
  PRIVATE_DEPS
    mmgr
    server/core/worker
)
