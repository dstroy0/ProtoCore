// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests for the GPIO map routes, over the HTTP server.
//
// A GET of the route gives the pin table as JSON. A POST of "pin=N&level=L" drives an output pin, and gives the table
// again. A body that does not parse draws 400, and a pin that is not a mapped output draws 403.

#include "server/signaling/gpio_map/gpio_map.h"

#include "network_drivers/transport/tcp/common/common.h" // conn_pool: the connection a request arrives on
#include "network_drivers/transport/tcp/tcp.h"
#include "protocore.h"          // handle and HttpConn
#include "protocore_net_host.h" // the host pins
#include "rx_feed.h"            // push_str: the request bytes, the way the wire gives them

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own

#include <unity.h>

static embed_u8 gpio_map_work[16]; // the borrow an entry takes; GpioMap never reads it

// Pin 5 is an output, and pin 6 is an input.
static protocore_gpio_pin s_pins[2] = {
    {5u, "led", PROTOCORE_GPIO_DIR_OUT, 0u},
    {6u, "button", PROTOCORE_GPIO_DIR_IN, 0u},
};

void setUp(void)
{
    protocore_server_reset();
    GpioMapV.args.pins_rw = s_pins;
    GpioMapV.args.count = 2u;
    GpioMapV.args.path = EMBED_NULL;
    GpioMap.begin(gpio_map_work);
}

void tearDown(void)
{
}

static const char *http_request(const char *request)
{
    conn_pool[0] = (TcpConn){0};
    conn_pool[0].id = 0;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &conn_pool[0].state, .value = CONN_ACTIVE);
    conn_pool[0].proto = PROTO_HTTP;
    conn_pool[0].pcb = protocore_net_host_pcb();
    HttpConnV.slot = 0;
    HttpConn.reset(protocore_http_conn_span());
    tcp_capture_reset();
    push_str(0, request);
    HttpConnV.slot = 0;
    HttpConn.parse(protocore_http_conn_span());
    handle();
    return tcp_captured();
}

static const char *found(const char *text, const char *part)
{
    return EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = text, .cap = MMGR_CARCER_MAX, .other = part,
                      .other_cap = MMGR_CARCER_MAX);
}

// The route is /gpio where the caller names no path. A GET gives the table as JSON.
void test_a_get_gives_the_pin_table_as_json(void)
{
    const char *const r = http_request("GET /gpio HTTP/1.1\r\nHost: x\r\n\r\n");
    TEST_ASSERT_NOT_NULL(found(r, "200 OK"));
    TEST_ASSERT_NOT_NULL(found(r, "application/json"));
    TEST_ASSERT_NOT_NULL(found(r, "\"led\""));
    TEST_ASSERT_NOT_NULL(found(r, "\"button\""));
}

// A POST to an output pin drives it, and gives the table with the new level.
void test_a_post_drives_an_output_pin(void)
{
    const char *const r = http_request("POST /gpio HTTP/1.1\r\nHost: x\r\nContent-Type: "
                                       "application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\npin=5&level=1");
    TEST_ASSERT_NOT_NULL(found(r, "200 OK"));
    TEST_ASSERT_NOT_NULL(found(r, "application/json"));
    TEST_ASSERT_EQUAL_UINT8(1u, protocore_platform_gpio_read(5u));
}

// A body with no level does not parse. Thus it draws 400, and drives no pin.
void test_a_post_that_does_not_parse_draws_400(void)
{
    protocore_gpio_host_set(5u, 0u);
    const char *const r = http_request("POST /gpio HTTP/1.1\r\nHost: x\r\nContent-Type: "
                                       "application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\npin=5");
    TEST_ASSERT_NOT_NULL(found(r, "400"));
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_platform_gpio_read(5u));
}

// An input pin is not a mapped output. Thus a POST to it draws 403, and drives no pin.
void test_a_post_to_an_input_pin_draws_403(void)
{
    protocore_gpio_host_set(6u, 0u);
    const char *const r = http_request("POST /gpio HTTP/1.1\r\nHost: x\r\nContent-Type: "
                                       "application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\npin=6&level=1");
    TEST_ASSERT_NOT_NULL(found(r, "403"));
    TEST_ASSERT_EQUAL_UINT8(0u, protocore_platform_gpio_read(6u));
}

// A path that the caller names takes the place of /gpio.
void test_the_caller_names_the_path(void)
{
    protocore_server_reset();
    GpioMapV.args.pins_rw = s_pins;
    GpioMapV.args.count = 2u;
    GpioMapV.args.path = "/io";
    GpioMap.begin(gpio_map_work);
    TEST_ASSERT_NOT_NULL(found(http_request("GET /io HTTP/1.1\r\nHost: x\r\n\r\n"), "200 OK"));
    TEST_ASSERT_NULL(found(http_request("GET /gpio HTTP/1.1\r\nHost: x\r\n\r\n"), "200 OK"));
}
