// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file server.c
 * @brief RFC 4254 sec 6: the subsystem and exec requests that name a file-transfer service.
 */

#include "protocore_config.h" // the entry point: the gate below

#if PROTOCORE_ENABLE_SSH

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/ssh/app/server/server.h"
#include "octetus_introitus_exitus/octetus_introitus_exitus.h" // byteio.rd_str: the RFC 4251 sec 5 string reader
#include "spatium/spatium.h"                                   // spat.cfrom: the request payload as a read span

#if PROTOCORE_ENABLE_SSH_SFTP || PROTOCORE_ENABLE_SSH_SCP
// A subsystem/exec CHANNEL_REQUEST can name a file-transfer service (SFTP or SCP). When it does, tag the
// channel and fire the matching open callback. `req.off` points at the request-specific argument, and the
// call can move it. The call sets `accept` for an accepted SFTP subsystem. The base accept set has exec.

void protocore_ssh_app_server_classify(const embed_u8 *work)
{
    (void)work;
    const embed_u8 i = SshAppServerV.slot;
    const embed_u32 channel = SshAppServerV.channel;
    const embed_u8 *rtype = SshAppServerV.req.rtype;
    const embed_u32 rtype_len = SshAppServerV.req.rtype_len;
    // The request payload, from the request-specific argument on. The code below gives its cursor back.
    mmgr_cspan req =
        EMBED_CALL(spat.cfrom, SpatiumCfg, .cbuf = SshAppServerV.req.payload, .cap = SshAppServerV.req.len);
    req.pos = SshAppServerV.req.off;
#if PROTOCORE_ENABLE_SSH_SFTP
    // Only the SFTP subsystem path flips acceptance. The base set already accepts the exec of scp.
    embed_bool *const accept = &SshAppServerV.accept;
    // subsystem "sftp": not in the base accept set. Thus accept it here and tag the channel for the SFTP binding.
    if (rtype_len == 9 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = rtype, .other = "subsystem", .bytes = 9) == 0)
    {
        const embed_u8 *arg = EMBED_NULL;
        embed_word arg_len = 0;
        if (EMBED_CALL(byteio.rd_str, OctetusCfg, .read_span = &req, .blob = &arg, .blob_bytes = &arg_len) &&
            arg_len == 4 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = arg, .other = "sftp", .bytes = 4) == 0)
        {
            *accept = EMBED_TRUE;
            SshConnectionV.chan.slot = i;
            SshConnectionV.chan.channel = channel;
            SshConnectionV.chan.service = SSH_CHAN_SERVICE_SFTP;
            SshConnection.channel_bind_service(protocore_ssh_connection_span());
            SshSftpOpenCb open_cb = protocore_ssh_channel_sftp_open_cb();
            if (open_cb)
            {
                open_cb(i, channel);
            }
        }
    }
#endif
#if PROTOCORE_ENABLE_SSH_SCP
    // exec "scp …": already accepted (exec is in the base set); tag the channel + hand the command to the binding.
    if (rtype_len == 4 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = rtype, .other = "exec", .bytes = 4) == 0)
    {
        const embed_u8 *arg = EMBED_NULL;
        embed_word arg_len = 0;
        if (EMBED_CALL(byteio.rd_str, OctetusCfg, .read_span = &req, .blob = &arg, .blob_bytes = &arg_len) &&
            arg_len >= 4 && EMBED_CALL(memor.cmp, MemoriaCfg, .src = arg, .other = "scp ", .bytes = 4) == 0)
        {
            SshConnectionV.chan.slot = i;
            SshConnectionV.chan.channel = channel;
            SshConnectionV.chan.service = SSH_CHAN_SERVICE_SCP;
            SshConnection.channel_bind_service(protocore_ssh_connection_span());
            SshScpOpenCb open_cb = protocore_ssh_channel_scp_open_cb();
            if (open_cb)
            {
                open_cb(i, channel, (const char *)arg, arg_len);
            }
        }
    }
#endif
    SshAppServerV.req.off = req.pos;
}

#else

void protocore_ssh_app_server_classify(const embed_u8 *work)
{
    (void)work;
}

#endif

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
SshAppServerVars SshAppServerV;

#endif // PROTOCORE_ENABLE_SSH
