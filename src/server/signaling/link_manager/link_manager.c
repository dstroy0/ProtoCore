// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file link_manager.c
 * @brief Multi-interface egress selection + graceful escalation/failover (see link_manager.h).
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_LINK_MANAGER

#include "server/signaling/link_manager/link_manager.h"

EMBED_BEGIN_DECLS

// The highest-priority interface that is up, or -1. Higher priority wins; the lower index breaks a
// tie, because best is the first entry seen at that priority.
static int select_best(const LinkManager *m)
{
    if (!m || !m->ifaces)
    {
        return -1;
    }
    int best = -1;
    for (embed_word i = 0; i < m->n; i++)
    {
        if (!m->ifaces[i].up)
        {
            continue;
        }
        if (best < 0 || m->ifaces[i].priority > m->ifaces[best].priority)
        {
            best = (int)i;
        }
    }
    return best;
}

void protocore_link_select(const embed_u8 *work)
{
    (void)work;
    LinkV.i32 = select_best(LinkV.args.m_ro);
}

void protocore_link_init(const embed_u8 *work)
{
    (void)work;
    LinkManager *m = LinkV.args.m;
    if (!m)
    {
        return;
    }
    m->ifaces = LinkV.args.ifaces;
    m->n = LinkV.args.ifaces ? LinkV.args.n : 0;
    m->active = select_best(m);
}

void protocore_link_active(const embed_u8 *work)
{
    (void)work;
    const LinkManager *m = LinkV.args.m_ro;
    LinkV.i32 = m ? m->active : -1;
}

void protocore_link_set(const embed_u8 *work)
{
    (void)work;
    LinkManager *m = LinkV.args.m;
    const embed_word idx = LinkV.args.idx;

    if (!m || !m->ifaces || idx >= m->n)
    {
        LinkV.from = m ? m->active : -1;
        LinkV.to = LinkV.from;
        LinkV.changed = EMBED_FALSE;
        return;
    }
    int prev = m->active;
    m->ifaces[idx].up = LinkV.args.up;
    m->active = select_best(m);
    LinkV.from = prev;
    LinkV.to = m->active;
    LinkV.changed = (m->active != prev);
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
LinkVars LinkV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_LINK_MANAGER
