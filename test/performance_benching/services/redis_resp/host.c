// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the Redis RESP2/RESP3 codec. It covers Resp.encode_command, where the device builds an
// outbound command. It also covers Resp.parse_reply, where the device decodes a server reply (the untrusted-input hot
// op). Both are pure (no sockets, no heap). Thus they link standalone. The device number comes from the rig /bench
// endpoint; this host ns/op + MB/s is a relative baseline.
//
// Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_REDIS=1 test/performance_benching/services/redis_resp/host.c
//   src/services/iot/redis_resp/redis_resp.c -o /tmp/br && /tmp/br
// ```

#define PROTOCORE_ENABLE_REDIS 1
#include "services/iot/redis_resp/redis_resp.h"

#include "host_bench.h"

static embed_u8 redis_resp_work[16]; // the borrow an entry takes; Resp never reads it

/** @brief Encode @p argc bulk strings as one command into @p out; the octets written. */
static embed_word resp_encode(char *out, embed_word cap, const char *const *argv, embed_word argc)
{
    RespV.out.buf = out;
    RespV.out.cap = cap;
    RespV.command.argv = argv;
    RespV.command.argv_len = EMBED_NULL;
    RespV.command.argc = argc;
    Resp.encode_command(redis_resp_work);
    return RespV.n;
}

/** @brief Decode the one value at the head of @p buf into @p r; the octets it consumed, 0 on a refusal. */
static embed_word resp_take(RespReply *r, const embed_u8 *buf, embed_word len)
{
    RespV.wire.buf = buf;
    RespV.wire.len = len;
    Resp.parse_reply(redis_resp_work);
    *r = RespV.reply;
    return RespV.ok ? RespV.n : 0;
}

int main(void)
{
    const char *const args[] = {"SET", "pc:sensor:temp", "21.4"};
    char cmd[128];
    embed_word clen = resp_encode(cmd, EMBED_SIZEOF(cmd), args, 3);

    // A representative RESP2 array reply (what a HGETALL / MGET returns).
    const embed_u8 reply[] = "*3\r\n$5\r\nhello\r\n:12345\r\n$-1\r\n";
    const embed_word rlen = EMBED_SIZEOF(reply) - 1;

    hbench_header();

    // encode a SET command.
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(2000000, sink += resp_encode(cmd, EMBED_SIZEOF(cmd), args, 3), ns);
        hbench_row("redis-resp", "encode SET command", ns, (double)clen);
        (void)sink;
    }
    // parse a reply: walk every value in the array (header + 3 children), as a client would.
    {
        volatile int sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            2000000,
            {
                embed_word off = 0;
                embed_word used = 0;
                RespReply r;
                while (off < rlen && (used = resp_take(&r, reply + off, rlen - off)) != 0)
                {
                    off += used;
                    sink += (int)r.type;
                }
            },
            ns);
        hbench_row("redis-resp", "parse array reply", ns, (double)rlen);
        (void)sink;
    }

    return 0;
}
