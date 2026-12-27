// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file net_addr.c
 * @brief The address of the stack as protocore_ip. See net_addr.h.
 */

#include "network_drivers/transport/net_addr/net_addr.h"

EMBED_BEGIN_DECLS

/**
 * @brief Copy the address of the stack into @p out.
 *
 * The address of the stack is a ::protocore_ip. A family that is neither v4 nor v6 leaves @p out PROTOCORE_IP_NONE.
 */
void protocore_net_addr_to_ip(const protocore_net_ip *a, protocore_ip *out)
{
    if (out == EMBED_NULL)
    {
        return;
    }
    const protocore_ip empty = {PROTOCORE_IP_NONE, {0}};
    *out = empty;
    if (a == EMBED_NULL || (a->family != PROTOCORE_IP_V4 && a->family != PROTOCORE_IP_V6))
    {
        return;
    }
    *out = *a;
}

/**
 * @brief Copy @p a into the address @p out of the stack.
 *
 * @return false when @p a carries no family. @p out is then PROTOCORE_IP_NONE.
 */
embed_bool protocore_net_addr_from_ip(const protocore_ip *a, protocore_net_ip *out)
{
    if (out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const protocore_ip empty = {PROTOCORE_IP_NONE, {0}};
    *out = empty;
    if (a == EMBED_NULL || (a->family != PROTOCORE_IP_V4 && a->family != PROTOCORE_IP_V6))
    {
        return EMBED_FALSE;
    }
    *out = *a;
    return EMBED_TRUE;
}

static void to_ip(const embed_u8 *work)
{
    (void)work;
    protocore_net_addr_to_ip(NetAddr.in.addr, NetAddr.in.out_ip);
}

static void from_ip(const embed_u8 *work)
{
    (void)work;
    NetAddr.ok = protocore_net_addr_from_ip(NetAddr.out.ip, NetAddr.out.out_addr);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
NetAddrNs NetAddr = {.to_ip = to_ip, .from_ip = from_ip};

EMBED_END_DECLS
