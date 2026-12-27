// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SimaticSerial.ino
 * @brief Siemens SIMATIC serial (3964R + RK512) - two link stations talking to each other on one device,
 *        the full interactive handshake + an RK512 FETCH round-trip, surfaced over HTTP (PROTOCORE_ENABLE_SIMATIC).
 *
 * services/fieldbus/simatic is a pure 3964R link + RK512 telegram codec; the RS-232 / RS-485 UART is normally the
 * application's. To show the whole protocol self-contained (no second device, no wiring), this sketch runs
 * TWO link contexts - station A (high priority) and station B (low priority) - and cross-wires their byte
 * sinks through small queues. Thus A's transmit feeds B's receive and vice versa. Each loop:
 *
 *   A sends an RK512 FETCH (read 2 words from DB5) framed by 3964R  ->  the STX/DLE handshake carries it to
 *   B  ->  B decodes the FETCH and replies with an RK512 reaction (status ok)  ->  the handshake carries it
 *   back to A. The last exchange is served as JSON at GET /simatic.
 *
 * On a real installation A would be this device and B a Siemens PtP CP over an RS-232/RS-485 UART; here both
 * live on-device to demonstrate + self-test the codec on the hardware.
 *
 * Build flags (platformio.ini):  build_flags = -DPROTOCORE_ENABLE_SIMATIC=1
 */

#define PROTOCORE_ENABLE_SIMATIC 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/fieldbus/simatic/simatic.h"
#include "server/clock/clock.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// A tiny byte queue to cross-wire the two stations without re-entrancy (a tx sink enqueues; loop() drains
// into the peer's rx).
struct ByteQ
{
    embed_u8 buf[128];
    embed_word head, tail;
};
static ByteQ q_a2b, q_b2a;
static void q_push(ByteQ *q, embed_u8 b)
{
    embed_word n = (q->head + 1) % EMBED_SIZEOF(q->buf);
    if (n != q->tail)
    {
        q->buf[q->head] = b;
        q->head = n;
    }
}
static bool q_pop(ByteQ *q, embed_u8 *b)
{
    if (q->head == q->tail)
    {
        return false;
    }
    *b = q->buf[q->tail];
    q->tail = (q->tail + 1) % EMBED_SIZEOF(q->buf);
    return true;
}

static Simatic3964Ctx sta_a, sta_b;

// Station A's transmit goes to B; B's transmit goes to A.
static void a_tx(void *u, embed_u8 b)
{
    (void)u;
    q_push(&q_a2b, b);
}
static void b_tx(void *u, embed_u8 b)
{
    (void)u;
    q_push(&q_b2a, b);
}

// Last exchange, for the HTTP view.
static volatile embed_u32 g_round = 0;
static char g_last_fetch[48] = "(none)";
static char g_last_reaction[48] = "(none)";

static void hexstr(char *out, embed_word cap, const embed_u8 *d, embed_word n)
{
    embed_word o = 0;
    for (embed_word i = 0; i < n && o + 3 < cap; i++)
    {
        o += (embed_word)([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_HEX, 2u, 0u, EMBED_NULL}, MMGR_END}; const mmgr_fval values[] = {MMGR_VHEX((embed_u64)(d[i]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(out + o), .cap = (embed_word)(cap - o), .spec = spec, .vals = values, .nvals = 1u); }());
    }
    out[o] = '\0';
}

// B received a telegram from A: decode the FETCH, reply with an RK512 reaction (status ok).
static void b_on_rx(void *u, const embed_u8 *d, embed_word n)
{
    (void)u;
    hexstr(g_last_fetch, EMBED_SIZEOF(g_last_fetch), d, n);
    Rk512Header h;
    SimaticV.parse_header_rk512_args.buf = d;
    SimaticV.parse_header_rk512_args.len = n;
    SimaticV.parse_header_rk512_args.out = &h;
    Simatic.parse_header_rk512(protocore_simatic_span());
    if (SimaticV.ok && h.cmd == RK512_CMD_FETCH)
    {
        embed_u8 react[8];
        SimaticV.build_reaction_rk512_args.buf = react;
        SimaticV.build_reaction_rk512_args.cap = EMBED_SIZEOF(react);
        SimaticV.build_reaction_rk512_args.status = 0x0000;
        Simatic.build_reaction_rk512(protocore_simatic_span());
        embed_word rn = SimaticV.n; // ok
        SimaticV.send_3964r_args.ctx = &sta_b;
        SimaticV.send_3964r_args.data = react;
        SimaticV.send_3964r_args.len = rn;
        SimaticV.send_3964r_args.now_ms = millis();
        Simatic.send_3964r(protocore_simatic_span());
    }
}

// A received B's reaction: record it and count the completed round.
static void a_on_rx(void *u, const embed_u8 *d, embed_word n)
{
    (void)u;
    hexstr(g_last_reaction, EMBED_SIZEOF(g_last_reaction), d, n);
    embed_u16 status = 0xFFFF;
    SimaticV.parse_reaction_rk512_args.buf = d;
    SimaticV.parse_reaction_rk512_args.len = n;
    SimaticV.parse_reaction_rk512_args.status = &status;
    SimaticV.parse_reaction_rk512_args.data = nullptr;
    SimaticV.parse_reaction_rk512_args.dlen = nullptr;
    Simatic.parse_reaction_rk512(protocore_simatic_span());
    if (SimaticV.ok && status == 0)
    {
        g_round++;
    }
}

static void handle_status(embed_u8 slot, HttpReq *req)
{
    (void)req;
    char body[192];
    int nn =
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"rounds\":") - 1u), "{\"rounds\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"lastFetchTelegram\":\"") - 1u), ",\"lastFetchTelegram\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"lastReactionTelegram\":\"") - 1u), "\",\"lastReactionTelegram\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"}") - 1u), "\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)((unsigned long)g_round)), MMGR_VSTR((const char *)(g_last_fetch)), MMGR_VSTR((const char *)(g_last_reaction))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(body), .cap = (embed_word)(EMBED_SIZEOF(body)), .spec = spec, .vals = values, .nvals = 3u); }());
    send_bin(slot, 200, "application/json", (const embed_u8 *)body, (embed_word)(nn < 0 ? 0 : nn));
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("SIMATIC 3964R/RK512 demo at http://%u.%u.%u.%u/simatic\n", PhysicalV.ip[0], PhysicalV.ip[1],
                  PhysicalV.ip[2], PhysicalV.ip[3]);

    // Both stations run the "R" (BCC) variant; A is high priority, B low (collision arbitration).
    SimaticV.init_3964r_args.ctx = &sta_a;
    SimaticV.init_3964r_args.high_priority = /*high_priority=*/true;
    SimaticV.init_3964r_args.with_bcc = /*with_bcc=*/true;
    SimaticV.init_3964r_args.tx = a_tx;
    SimaticV.init_3964r_args.rx = a_on_rx;
    SimaticV.init_3964r_args.user = nullptr;
    Simatic.init_3964r(protocore_simatic_span());
    SimaticV.init_3964r_args.ctx = &sta_b;
    SimaticV.init_3964r_args.high_priority = /*high_priority=*/false;
    SimaticV.init_3964r_args.with_bcc = /*with_bcc=*/true;
    SimaticV.init_3964r_args.tx = b_tx;
    SimaticV.init_3964r_args.rx = b_on_rx;
    SimaticV.init_3964r_args.user = nullptr;
    Simatic.init_3964r(protocore_simatic_span());

    on_http("/simatic", HTTP_GET, handle_status);
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
    embed_u32 now = millis();

    // Pump the cross-wire: bytes A sent -> B's receiver, bytes B sent -> A's receiver.
    embed_u8 b;
    while (q_pop(&q_a2b, &b))
    {
        SimaticV.rx_byte_3964r_args.ctx = &sta_b;
        SimaticV.rx_byte_3964r_args.b = b;
        SimaticV.rx_byte_3964r_args.now_ms = now;
        Simatic.rx_byte_3964r(protocore_simatic_span());
    }
    while (q_pop(&q_b2a, &b))
    {
        SimaticV.rx_byte_3964r_args.ctx = &sta_a;
        SimaticV.rx_byte_3964r_args.b = b;
        SimaticV.rx_byte_3964r_args.now_ms = now;
        Simatic.rx_byte_3964r(protocore_simatic_span());
    }
    SimaticV.tick_3964r_args.ctx = &sta_a;
    SimaticV.tick_3964r_args.now_ms = now;
    Simatic.tick_3964r(protocore_simatic_span());
    SimaticV.tick_3964r_args.ctx = &sta_b;
    SimaticV.tick_3964r_args.now_ms = now;
    Simatic.tick_3964r(protocore_simatic_span());

    // Kick off a new FETCH from A once both stations are idle (previous exchange finished).
    static embed_u32 last = 0;
    SimaticV.idle_3964r_args.ctx = &sta_a;
    Simatic.idle_3964r(protocore_simatic_span());
    const bool a_idle = SimaticV.ok;
    SimaticV.idle_3964r_args.ctx = &sta_b;
    Simatic.idle_3964r(protocore_simatic_span());
    if (a_idle && SimaticV.ok && now - last >= 1000)
    {
        last = now;
        embed_u8 fetch[8];
        SimaticV.build_fetch_rk512_args.buf = fetch;
        SimaticV.build_fetch_rk512_args.cap = EMBED_SIZEOF(fetch);
        SimaticV.build_fetch_rk512_args.area = RK512_AREA_DB;
        SimaticV.build_fetch_rk512_args.dbnr = 5;
        SimaticV.build_fetch_rk512_args.addr = 0x0000;
        SimaticV.build_fetch_rk512_args.wcount = 2;
        Simatic.build_fetch_rk512(protocore_simatic_span());
        embed_word fn = SimaticV.n;
        SimaticV.send_3964r_args.ctx = &sta_a;
        SimaticV.send_3964r_args.data = fetch;
        SimaticV.send_3964r_args.len = fn;
        SimaticV.send_3964r_args.now_ms = now;
        Simatic.send_3964r(protocore_simatic_span());
    }
}
