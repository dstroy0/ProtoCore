# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

protocore_add_module(network_drivers/application/dns/dns
  GATE PROTOCORE_ENABLE_DNS
  SOURCES dns.c
  DEPS
    network_drivers/application/dns/dns_resolver
    network_drivers/application/dns/dns_server
)
