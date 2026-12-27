// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// SMB 3.1.1 interop driver: run the real PC smb_client engine (network_drivers/application/smb) over a live TCP socket
// against a real Samba/Windows server, proving the on-the-wire session - dialect 3.1.1, the
// preauth-integrity chain, the SP800-108-derived signing key, AES-128-CMAC message signing, and the
// NTLMSSP MIC - interoperates with a third-party implementation, not just the host mock. This is a
// MANUAL interop test (it needs a running server); see README.md for how to stand one up and build/run.
//
// Config via environment (all optional): SMB_HOST (127.0.0.1), SMB_PORT (445), SMB_USER, SMB_PASS,
// SMB_DOMAIN (""), SMB_SHARE (\\host\share UNC), SMB_PATH (file name). Exit 0 on a byte-exact round trip.

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "network_drivers/application/smb/smb2/smb2.h"
#include "network_drivers/application/smb/smb_client/smb_client.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

static int sock_send(void *ctx, const embed_u8 *data, embed_word len)
{
    int fd = *(int *)ctx;
    embed_word off = 0;
    while (off < len)
    {
        ssize_t w = send(fd, data + off, len - off, 0);
        if (w <= 0)
        {
            return -1;
        }
        off += (embed_word)w;
    }
    return (int)len;
}
static int sock_recv(void *ctx, embed_u8 *buf, embed_word cap)
{
    int fd = *(int *)ctx;
    return (int)recv(fd, buf, cap, 0);
}
// The values of the environment that the run reads, one entry for each call of env_or. Each value stays for the run.
#define ENV_SLOTS 8u
#define ENV_VALUE_MAX 256u
static char s_env[ENV_SLOTS][ENV_VALUE_MAX];
static unsigned s_env_used;

// The value of the environment variable @p k. It is @p dflt where the variable does not exist, is empty, or finds no
// free entry.
static const char *env_or(const char *k, const char *dflt)
{
    if (s_env_used >= ENV_SLOTS)
    {
        return dflt;
    }
    char *const out = s_env[s_env_used];
    if (!protocore_platform_env_get(k, out, ENV_VALUE_MAX) || out[0] == '\0')
    {
        return dflt;
    }
    s_env_used++;
    return out;
}
static const char *algo_name(Smb2SignAlgo a)
{
    return a == SMB2_SIGN_ALGO_AES_CMAC ? "AES-CMAC" : "HMAC-SHA256";
}

int main()
{
    const char *ip = env_or("SMB_HOST", "127.0.0.1");
    int port = ((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (env_or("SMB_PORT", "445"))));

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in sa;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&sa), .val = (embed_u8)(0), .bytes = (sizeof(sa)));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((embed_u16)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    if (connect(fd, (sockaddr *)&sa, sizeof(sa)) != 0)
    {
        ([&]() -> embed_word {
            static const mmgr_field spec[] = {
                {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("CONNECT FAILED to ") - 1u), "CONNECT FAILED to "},
                MMGR_STR,
                {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(":") - 1u), ":"},
                MMGR_I64,
                {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                MMGR_END};
            const mmgr_fval values[] = {MMGR_VSTR((const char *)(ip)), MMGR_VI64((embed_i64)(port))};
            return protocore_console_put(PROTOCORE_CONSOLE_OUT, spec, values, 2u);
        }());
        return 2;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    SmbConfig cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&cfg), .val = (embed_u8)(0), .bytes = (sizeof(cfg)));
    cfg.user = env_or("SMB_USER", "pcuser");
    cfg.pass = env_or("SMB_PASS", "SmbPass123!");
    cfg.domain = env_or("SMB_DOMAIN", "");
    cfg.workstation = "PCCLIENT";
    cfg.share = env_or("SMB_SHARE", "\\\\127.0.0.1\\pcshare");
    cfg.path = env_or("SMB_PATH", "interop.txt");
    cfg.desired_access = SMB2_FILE_GENERIC_READ | SMB2_FILE_GENERIC_WRITE;
    cfg.disposition = SMB2_FILE_OVERWRITE_IF;

    SmbHandle h;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&h), .val = (embed_u8)(0), .bytes = (sizeof(h)));
    SmbResult smb_client_value = SmbClient.smb_open(protocore_smb_client_span(), &cfg, &h, sock_send, sock_recv, &fd);
    SmbResult r = smb_client_value;
    ([&]() -> embed_word {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("smb_open -> ") - 1u), "smb_open -> "},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)((int)r))};
        return protocore_console_put(PROTOCORE_CONSOLE_OUT, spec, values, 1u);
    }());
    if (r != SMB_OK)
    {
        close(fd);
        return 3;
    }
    ([&]() -> embed_word {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("  signing_active=") - 1u), "  signing_active="},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" algo=") - 1u), " algo="},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)(h.signing_active)),
                                    MMGR_VSTR((const char *)(algo_name(h.signing_algo)))};
        return protocore_console_put(PROTOCORE_CONSOLE_OUT, spec, values, 2u);
    }());

    const char *payload = "ProtoCore SMB 3.1.1 CMAC interop payload - 0123456789";
    embed_word plen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (payload), .cap = MMGR_CARCER_MAX);
    embed_word wrote = 0;
    SmbResult smb_client_value2 = SmbClient.smb_write(protocore_smb_client_span(), &h, 0, (const embed_u8 *)payload,
                                                      plen, &wrote, sock_send, sock_recv, &fd);
    r = smb_client_value2;
    ([&]() -> embed_word {
        static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(sizeof("smb_write -> ") - 1u), "smb_write -> "},
                                          MMGR_I64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" (") - 1u), " ("},
                                          MMGR_U64,
                                          {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" bytes)\n") - 1u), " bytes)\n"},
                                          MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)((int)r)), MMGR_VU64((embed_u64)(wrote))};
        return protocore_console_put(PROTOCORE_CONSOLE_OUT, spec, values, 2u);
    }());

    // Read back on the same open handle (a second smb_open would re-NEGOTIATE, which SMB2 forbids on an
    // existing connection). The handle was opened GENERIC_READ|GENERIC_WRITE. Thus a read at 0 works.
    embed_u8 buf[256];
    embed_word got = 0;
    SmbResult smb_client_value3 =
        SmbClient.smb_read(protocore_smb_client_span(), &h, 0, buf, sizeof(buf), &got, sock_send, sock_recv, &fd);
    r = smb_client_value3;
    embed_bool match =
        (got == plen) &&
        (((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (buf), .other = (payload), .bytes = (plen))) == 0);
    ([&]() -> embed_word {
        static const mmgr_field spec[] = {
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("smb_read -> ") - 1u), "smb_read -> "},
            MMGR_I64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" (") - 1u), " ("},
            MMGR_U64,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof(" bytes) match=") - 1u), " bytes) match="},
            MMGR_STR,
            {MMGR_FK_LIT, 0u, (embed_u16)(sizeof("\n") - 1u), "\n"},
            MMGR_END};
        const mmgr_fval values[] = {MMGR_VI64((embed_i64)((int)r)), MMGR_VU64((embed_u64)(got)),
                                    MMGR_VSTR((const char *)(match ? "YES" : "NO"))};
        return protocore_console_put(PROTOCORE_CONSOLE_OUT, spec, values, 3u);
    }());

    SmbClient.smb_close(protocore_smb_client_span(), &h, sock_send, sock_recv, &fd);
    close(fd);
    return match ? 0 : 4;
}
