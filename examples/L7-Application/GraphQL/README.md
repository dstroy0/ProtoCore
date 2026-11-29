# GraphQL - a GraphQL query endpoint

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_GRAPHQL`

## What this example teaches

GraphQL lets the client tell exactly which fields it wants in one request. POST a query to `/graphql`.
The device resolves the selected fields, and returns a `{"data":{...}}` response with the shape of the
query. Thus the same endpoint serves a minimal phone client and a large dashboard, with no new routes.

**A resolver answers one scalar per dotted path.** Nested selections become dotted
paths (`net.rssi`); arguments are visible to the resolver for that field:

```cpp
static bool resolver(const char *path, const protocore_gql_args *args, protocore_gql_value *out) {
    if (!strcmp(path, "heap"))     { out->type = protocore_gql_type::PROTOCORE_GQL_INT; out->i = ESP.getFreeHeap(); return true; }
    if (!strcmp(path, "net.rssi")) { out->type = protocore_gql_type::PROTOCORE_GQL_INT; out->i = Physical.wifi->rssi();       return true; }
    if (!strcmp(path, "greet")) {
        const char *who = "?";
        protocore_gql_arg_str(args, "name", &who);   // read the field's argument
        static char b[64]; snprintf(b, sizeof(b), "hi %s", who);
        out->type = protocore_gql_type::PROTOCORE_GQL_STR; out->s = b; return true;
    }
    return false; // -> null
}
```

A field with a sub-selection (such as `net`) is an object. The engine builds it, and calls the resolver for
each child in turn. A resolver that returns false gives `null`.

**One call runs a query.** The engine reads the body, walks the selection set, and writes the response
envelope:

```cpp
protocore_gql_result rc = protocore_graphql_execute(req->body, req->body_len, resolver, body, sizeof(body));
send_text(id, rc == protocore_gql_result::PROTOCORE_GQL_OK ? 200 : 400, "application/json", body);
```

It writes `{"data":...}` on success, or `{"errors":...}` on a parse error. The usual reply to an error is
`200`, with the GraphQL error envelope.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_GRAPHQL=1" \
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
// SPDX-License-Identifier: AGPL-3.0-or-later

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
#include "network_drivers/physical/physical/physical.h"
#include "services/iot/graphql/graphql.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


static bool resolver(const char *path, const protocore_gql_args *args, protocore_gql_value *out)
{
    if (!strcmp(path, "heap"))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = ESP.getFreeHeap();
        return true;
    }
    if (!strcmp(path, "uptime"))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = millis() / 1000;
        return true;
    }
    if (!strcmp(path, "net.rssi"))
    {
        out->type = protocore_gql_type::PROTOCORE_GQL_INT;
        out->i = protocore_physical_rssi();
        return true;
    }
    if (!strcmp(path, "net.ip"))
    {
        static char ip[20];
        uint32_t v4 = protocore_physical_egress_ipv4();
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", (unsigned)(v4 & 0xFF), (unsigned)((v4 >> 8) & 0xFF),
                 (unsigned)((v4 >> 16) & 0xFF), (unsigned)((v4 >> 24) & 0xFF));
        out->type = protocore_gql_type::PROTOCORE_GQL_STR;
        out->s = ip;
        return true;
    }
    if (!strcmp(path, "greet"))
    {
        GraphQLV.argument.values = args;
        GraphQLV.argument.name = "name";
        GraphQL.arg_str(protocore_graphql_span());
        const char *who = GraphQLV.ok ? GraphQLV.text : "?";
        static char b[64];
        snprintf(b, sizeof(b), "hi %s", who);
        out->type = protocore_gql_type::PROTOCORE_GQL_STR;
        out->s = b;
        return true;
    }
    return false; // -> null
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
    uint32_t ip = protocore_physical_egress_ipv4(); // library egress IP (network byte order), no Arduino WiFi
    Serial.printf("\nIP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    on_http("/graphql", HTTP_POST, [](uint8_t id, HttpReq *req) {
        char body[512];
        GraphQLV.request.document = (const char *)req->body;
        GraphQLV.request.len = req->body_len;
        GraphQLV.request.resolver = resolver;
        GraphQLV.response.out = body;
        GraphQLV.response.cap = sizeof(body);
        GraphQL.execute(protocore_graphql_span());
        protocore_gql_result rc = GraphQLV.result;
        // The engine writes {"data":...} on success or {"errors":...} on a parse
        // error; 200 with the GraphQL error envelope is the conventional reply.
        send_text(id, rc == protocore_gql_result::PROTOCORE_GQL_OK ? 200 : 400, "application/json", body);
    });

    begin_http(80, NULL);
}

void loop()
{
    handle();
}
```
