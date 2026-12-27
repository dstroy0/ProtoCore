// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// CCOUNT microbenchmark for the bounded-run search (cellularum_laboro/cellularum_laboro.h).
//
// cellul.find dispatches on the needle's length and the shapes cost differently: one byte needs no
// funnel, no lookahead word and no extent mask; two or three settle every start position in a word
// at once through a mask chain; past that the anchor+verify body walks candidate lanes out of a
// mask, which is the only shape whose cost depends on what the haystack holds. Each is timed
// against a hit in the first word and against a miss that scans the whole run, because those are
// the two ends of what a shape costs.
//
// The haystack is 32 KB of repeated request headers, long enough that the word loops and not the
// call dominate, with a marker planted at a known head and tail offset.
#include "cellularum_laboro/cellularum_laboro.h"
#include "device_bench.h"

#define HAY_LEN 32768u
#define MARK "X-Marker-Here"
#define MARK_LEN (EMBED_SIZEOF(MARK) - 1u)
#define HEAD_AT 96u
#define TAIL_AT (HAY_LEN - 128u)

static char hay[HAY_LEN + 1u];

static void fill_hay(void)
{
    static const char unit[] = "Host: gateway.local\r\nUser-Agent: protocore/1.0\r\nAccept: application/json\r\n";
    const embed_word u = EMBED_SIZEOF(unit) - 1u;
    for (embed_word i = 0; i < HAY_LEN; i++)
    {
        hay[i] = unit[i % u];
    }
    for (embed_word i = 0; i < MARK_LEN; i++)
    {
        hay[HEAD_AT + i] = MARK[i];
        hay[TAIL_AT + i] = MARK[i];
    }
    hay[HAY_LEN] = '\0';
}

void dbench_run(void)
{
    fill_hay();

    for (;;)
    {
        DBENCH_BANNER("protostr");
        volatile embed_address sink = 0;

        // One byte: the match mask and the terminator mask are the same shape. Thus whichever names
        // the lower lane settles it. ':' recurs every few bytes, '~' never occurs.
        DBENCH_OP("find 1B hit head", 2000,
                  sink += (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN,
                                                    .other = ":", .other_cap = EMBED_SIZEOF(":"), .ci = EMBED_FALSE));
        DBENCH_OP("find 1B miss 32K", 2000,
                  sink += (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN,
                                                    .other = "~", .other_cap = EMBED_SIZEOF("~"), .ci = EMBED_FALSE));

        // Two and three bytes: one chain of shifted masks decides every start in the word, at a cost
        // per word that does not depend on what the haystack holds. "zqx" never occurs. Thus the miss
        // times that chain with no candidate ever reaching a verify.
        DBENCH_OP("find 2B hit head", 2000,
                  sink +=
                  (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN, .other = "\r\n",
                                            .other_cap = EMBED_SIZEOF("\r\n"), .ci = EMBED_FALSE));
        DBENCH_OP("find 2B miss 32K", 2000,
                  sink += (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN,
                                                    .other = "zq", .other_cap = EMBED_SIZEOF("zq"), .ci = EMBED_FALSE));
        DBENCH_OP("find 3B miss 32K", 2000,
                  sink +=
                  (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN, .other = "zqx",
                                            .other_cap = EMBED_SIZEOF("zqx"), .ci = EMBED_FALSE));

        // Past three: the anchor mask, then a candidate walked out of it per set lane.
        DBENCH_OP("find 13B hit head", 2000,
                  sink += (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN,
                                                    .other = MARK, .other_cap = EMBED_SIZEOF(MARK), .ci = EMBED_FALSE));
        DBENCH_OP("find 13B miss 32K", 2000,
                  sink += (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN,
                                                    .other = "X-Marker-Herz",
                                                    .other_cap = EMBED_SIZEOF("X-Marker-Herz"), .ci = EMBED_FALSE));

        // Case folding runs the same walk on a folded syndrome.
        DBENCH_OP("find 13B hit head ci", 2000,
                  sink += (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN,
                                                    .other = "x-marker-here",
                                                    .other_cap = EMBED_SIZEOF("x-marker-here"), .ci = EMBED_TRUE));
        DBENCH_OP("find 13B miss 32K ci", 2000,
                  sink += (embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN,
                                                    .other = "x-marker-herz",
                                                    .other_cap = EMBED_SIZEOF("x-marker-herz"), .ci = EMBED_TRUE));

        // What walking the same 32 KB costs with no matching to do, as the floor the scans sit above.
        DBENCH_OP("len 32K", 2000, sink += EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = hay, .cap = HAY_LEN + 1u));

        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("protostr")
