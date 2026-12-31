# GraphQL - a GraphQL query endpoint

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_GRAPHQL`

## What this example teaches

GraphQL lets the client tell exactly which fields it wants in one request. POST a query to `/graphql`.
The device resolves the selected fields, and returns a `{"data":{...}}` response with the shape of the
query. Thus the same endpoint serves a minimal phone client and a large dashboard, with no new routes.

**A resolver answers one scalar per dotted path.** Nested selections become dotted
paths (`net.rssi`); arguments are visible to the resolver for that field:

```cpp
static bool resolver(const char *path, const protocore_gql_args *args, protocore_gql_value *out)
{
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("heap"), .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = ESP.getFreeHeap();
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("uptime"), .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = millis() / 1000;
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("net.rssi"), .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = protocore_physical_rssi();
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("net.ip"), .ci = EMBED_FALSE)))
    {
        static char ip[20];
        Physical.egress_ip(protocore_physical_span()); // octet n of the egress IPv4 is PhysicalV.ip[n]
        // numer.build writes the text here.
        out->type = protocore_gql_type::PROTOCORE_GQL_STR;
        out->s = ip;
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("greet"), .ci = EMBED_FALSE)))
    {
        GraphQLV.argument.values = args;
        GraphQLV.argument.name = "name";
        GraphQL.arg_str(protocore_graphql_span());
        const char *who = GraphQLV.ok ? GraphQLV.text : "?";
        static char b[64];
        // numer.build writes the text here.
        out->type = protocore_gql_type::PROTOCORE_GQL_STR;
        out->s = b;
        return true;
    }
    return false; // -> null, and an entry in "errors"
}
```

A field with a sub-selection (such as `net`) is an object. The engine builds it, and calls the resolver for
each child in turn. A resolver that returns false gives `null`, and an entry in `errors` with the path of the field.

**One call runs a query.** The engine reads the body, walks the selection set, and writes the response
envelope:

```cpp
GraphQLV.request.document = (const char *)req->body;
GraphQLV.request.len = req->body_len;
GraphQLV.request.resolver = resolver;
GraphQLV.response.out = body;
GraphQLV.response.cap = EMBED_SIZEOF(body);
GraphQL.execute(protocore_graphql_span());
protocore_gql_result rc = GraphQLV.result;
// The engine writes {"data":...} on success or {"errors":...} on a parse
// error; 200 with the GraphQL error envelope is the conventional reply.
send_text(id, rc == protocore_gql_result::PROTOCORE_GQL_OK ? 200 : 400, "application/json", body);
```

It writes `{"data":...}` on success, or `{"errors":...}` on a parse error. The usual reply to an error is
`200`, with the GraphQL error envelope.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_GRAPHQL=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/GraphQL/GraphQL.ino
```

```sh
curl -s --data '{ heap uptime net { rssi } }' http://<ip>/graphql
# {"data":{"heap":210000,"uptime":42,"net":{"rssi":-50}}}
curl -s --data '{ greet(name: "world") }' http://<ip>/graphql
# {"data":{"greet":"hi world"}}
```

## Annotated source

The complete sketch ([`GraphQL.ino`](GraphQL.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file GraphQL.ino
 * @brief GraphQL query endpoint (PROTOCORE_ENABLE_GRAPHQL).
 *
 * POST a GraphQL query to /graphql; the device resolves the selected fields and
 * returns a `{"data":{...}}` response shaped exactly by the query - one endpoint,
 * the client decides what it needs.
 *
 *   curl -s --data '{ heap uptime net { rssi } }' http://<ip>/graphql
 *     -> {"data":{"heap":210000,"uptime":42,"net":{"rssi":-50}}}
 *   curl -s --data '{ greet(name: "world") }' http://<ip>/graphql
 *     -> {"data":{"greet":"hi world"}}
 *
 * The resolver answers one scalar per dotted path; a field with a sub-selection
 * (like `net`) is an object the engine builds by recursing. Arguments on a field
 * are visible to the resolver for that field and its descendants.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_GRAPHQL=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_GRAPHQL 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/graphql/graphql.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static bool resolver(const char *path, const protocore_gql_args *args, protocore_gql_value *out)
{
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("heap"), .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = ESP.getFreeHeap();
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("uptime"), .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = millis() / 1000;
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("net.rssi"), .ci = EMBED_FALSE)))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = protocore_physical_rssi();
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("net.ip"), .ci = EMBED_FALSE)))
    {
        static char ip[20];
        Physical.egress_ip(protocore_physical_span()); // octet n of the egress IPv4 is PhysicalV.ip[n]
        ([&]() -> int { static const mmgr_field spec[] = {MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(".") - 1u), "."}, MMGR_U64, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((embed_u64)(PhysicalV.ip[0])), MMGR_VU64((embed_u64)(PhysicalV.ip[1])), MMGR_VU64((embed_u64)(PhysicalV.ip[2])), MMGR_VU64((embed_u64)(PhysicalV.ip[3]))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(ip), .cap = (embed_word)(EMBED_SIZEOF(ip)), .spec = spec, .vals = values, .nvals = 4u); }());
        out->type = protocore_gql_type::PROTOCORE_GQL_STR;
        out->s = ip;
        return true;
    }
    if (!(!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (path), .cap = MMGR_CARCER_MAX, .other = ("greet"), .ci = EMBED_FALSE)))
    {
        GraphQLV.argument.values = args;
        GraphQLV.argument.name = "name";
        GraphQL.arg_str(protocore_graphql_span());
        const char *who = GraphQLV.ok ? GraphQLV.text : "?";
        static char b[64];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("hi ") - 1u), "hi "}, MMGR_STR, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(who))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 1u); }());
        out->type = protocore_gql_type::PROTOCORE_GQL_STR;
        out->s = b;
        return true;
    }
    return false; // -> null, and an entry in "errors"
}

void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/graphql", HTTP_POST, [](embed_u8 id, HttpReq *req) {
        char body[512];
        GraphQLV.request.document = (const char *)req->body;
        GraphQLV.request.len = req->body_len;
        GraphQLV.request.resolver = resolver;
        GraphQLV.response.out = body;
        GraphQLV.response.cap = EMBED_SIZEOF(body);
        GraphQL.execute(protocore_graphql_span());
        protocore_gql_result rc = GraphQLV.result;
        // The engine writes {"data":...} on success or {"errors":...} on a parse
        // error; 200 with the GraphQL error envelope is the conventional reply.
        send_text(id, rc == protocore_gql_result::PROTOCORE_GQL_OK ? 200 : 400, "application/json", body);
    });

    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
